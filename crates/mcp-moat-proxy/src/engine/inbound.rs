//! Client to server: policy checks, approvals, DLP on requests and forwarding to the child.
use super::*;

const MAX_WAITING_APPROVALS: usize = 256;

pub(super) struct Inbound<R, W> {
    pub client_in: R,
    pub policy: Arc<PolicyEngine>,
    pub console: Arc<Mutex<Option<DirectConsole>>>,
    pub no_prompt: bool,
    pub session_cache: Arc<Mutex<SessionApprovalCache>>,
    pub client_out_for_inbound: Arc<Mutex<W>>,
    pub priority_tx_clone: tokio::sync::mpsc::Sender<QueuedLine>,
    pub normal_tx_clone: tokio::sync::mpsc::Sender<QueuedLine>,
    pub queue_budget: Arc<tokio::sync::Semaphore>,
    pub priority_budget: Arc<tokio::sync::Semaphore>,
    pub console_gate: Arc<tokio::sync::Semaphore>,
    pub shutdown_cancel: Arc<AtomicBool>,
    pub active_approvals: Arc<Mutex<ActiveApprovals>>,
    pub log_inbound: audit::AuditLogger,
    pub has_audit: bool,
    pub audit_failed_for_inbound: Arc<AtomicBool>,
    pub approval_tasks_inbound: Arc<Mutex<JoinSet<()>>>,
}

/// True if any JSON number token in `line` loses precision or differs from `serde_json::Number`'s
/// canonical string form (for example `9007199254740993.0`, `18446744073709551616`, `1e0`).
fn has_rounded_json_number(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            let tok = &line[start..i];
            match serde_json::from_str::<serde_json::Number>(tok) {
                Ok(n) if n.to_string() == tok => {}
                _ => return true,
            }
            continue;
        }
        i += 1;
    }
    false
}

async fn send_queued<W: AsyncWrite + Unpin>(
    tx: &tokio::sync::mpsc::Sender<QueuedLine>,
    budget: &Arc<tokio::sync::Semaphore>,
    client_out: &Arc<Mutex<W>>,
    req_id: Option<serde_json::Value>,
    line: String,
) -> bool {
    let cost = line_cost_kib(line.len());
    let Ok(permit) = Arc::clone(budget).acquire_many_owned(cost).await else {
        return false;
    };
    send_line(tx, permit, client_out, req_id, line).await
}

/// Queues a line whose budget is already reserved. If the server is gone, the client is told.
async fn send_line<W: AsyncWrite + Unpin>(
    tx: &tokio::sync::mpsc::Sender<QueuedLine>,
    permit: tokio::sync::OwnedSemaphorePermit,
    client_out: &Arc<Mutex<W>>,
    req_id: Option<serde_json::Value>,
    line: String,
) -> bool {
    if tx
        .send(QueuedLine {
            line,
            _permit: permit,
        })
        .await
        .is_err()
    {
        if let Some(id) = req_id {
            let err_resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32603,
                    "message": "Request not forwarded: wrapped server closed its input stream"
                }
            });
            let mut out = client_out.lock().await;
            let _ = out.write_all(format!("{err_resp}\n").as_bytes()).await;
            let _ = out.flush().await;
        }
        return false;
    }
    true
}

pub(super) async fn run<R, W>(inbound: Inbound<R, W>)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Inbound {
        client_in,
        policy,
        console,
        no_prompt,
        session_cache,
        client_out_for_inbound,
        priority_tx_clone,
        normal_tx_clone,
        queue_budget,
        priority_budget,
        console_gate,
        shutdown_cancel,
        active_approvals,
        log_inbound,
        has_audit,
        audit_failed_for_inbound,
        approval_tasks_inbound,
    } = inbound;
    let mut framed_in = FramedRead::new(client_in, LossyLines::new());
    let mut ping_window_start = std::time::Instant::now();
    let mut ping_count_in_window = 0usize;
    // Calls that wait for the operator have their own budget: they must not hold up the others.
    let approval_budget = Arc::new(tokio::sync::Semaphore::new(QUEUE_BUDGET_KIB as usize));
    let audit_ok_flag = Arc::clone(&audit_failed_for_inbound);
    let audit_ok = move || !audit_ok_flag.load(Ordering::Acquire);

    while let Some(line_res) = framed_in.next().await {
        {
            let mut tasks = approval_tasks_inbound.lock().await;
            while tasks.try_join_next().is_some() {}
            active_approvals.lock().await.retain_finished();
        }
        match line_res {
            Ok(line) => {
                // Some servers (Python) also end a line at CR or Unicode line separators, and
                // would read part of this message as an unchecked second message.
                let line = normalize_line_breaks(&line);
                let line = repair_surrogates(&line);
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                // Never log the line itself: it can hold arguments and secrets.
                debug!(bytes = trimmed.len(), "Inbound line from client");

                // Reject JSON-RPC batch arrays immediately (Fail-Closed, -32600)
                if trimmed.starts_with('[') {
                    if has_audit {
                        log_inbound(
                            AuditDirection::Inbound,
                            "batch".to_string(),
                            None,
                            None,
                            Some(AuditDecision::Block {
                                reason: "Batch requests are not supported".to_string(),
                            }),
                            None,
                            Some(trimmed.to_string()),
                            None,
                        );
                    }
                    if !audit_ok() {
                        reply_audit_failed(&client_out_for_inbound, Some(serde_json::Value::Null))
                            .await;
                        continue;
                    }

                    let err_resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32600,
                            "message": "Batch requests are not supported by mcp-moat"
                        }
                    });
                    let mut out = client_out_for_inbound.lock().await;
                    let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                    let _ = out.flush().await;
                    continue;
                }

                // Strict JSON-RPC Deserialization (Fail-Closed: -32600 for Invalid Request, -32700 for Parse error)
                let req = match parse_client_message(trimmed) {
                    Ok(r) => r,
                    Err(e) => {
                        // A reply to a server request (roots/list, sampling, elicitation)
                        // has no method and is passed on.
                        let is_response = is_client_response(trimmed);
                        if is_response {
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    "response".to_string(),
                                    None,
                                    None,
                                    Some(AuditDecision::Allow),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }
                            if !audit_ok() {
                                // a response gets no reply
                                continue;
                            }
                            if !send_queued(
                                &normal_tx_clone,
                                &queue_budget,
                                &client_out_for_inbound,
                                None,
                                format!("{}\n", trimmed),
                            )
                            .await
                            {
                                break;
                            }
                            continue;
                        }
                        let (err_code, err_name) =
                            match serde_json::from_str::<serde_json::Value>(trimmed) {
                                Ok(_) => (-32600, "Invalid Request"),
                                Err(_) => (-32700, "Parse error"),
                            };
                        // The serde message can quote parts of the input; log position only.
                        warn!(
                            "Rejecting malformed JSON-RPC line from client: {} (line {}, column {})",
                            err_name,
                            e.line(),
                            e.column()
                        );
                        if has_audit {
                            log_inbound(
                                AuditDirection::Inbound,
                                "parse_error".to_string(),
                                None,
                                None,
                                Some(AuditDecision::Block {
                                    reason: format!("{}: {}", err_name, e),
                                }),
                                None,
                                Some(trimmed.to_string()),
                                None,
                            );
                        }
                        if !audit_ok() {
                            reply_audit_failed(
                                &client_out_for_inbound,
                                Some(serde_json::Value::Null),
                            )
                            .await;
                            continue;
                        }

                        let err_resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": {
                                "code": err_code,
                                "message": format!("{}: {}", err_name, e)
                            }
                        });
                        let mut out = client_out_for_inbound.lock().await;
                        let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                        let _ = out.flush().await;
                        continue;
                    }
                };

                debug!(
                    method = log_token(&req.method),
                    id = %log_id(&req.id),
                    bytes = trimmed.len(),
                    "Inbound request"
                );

                // Validate JSON-RPC 2.0 version
                if req.jsonrpc != "2.0" {
                    warn!("Rejecting request with invalid jsonrpc version");
                    if has_audit {
                        log_inbound(
                            AuditDirection::Inbound,
                            req.method.clone(),
                            None,
                            None,
                            Some(AuditDecision::Block {
                                reason: "jsonrpc must be '2.0'".to_string(),
                            }),
                            None,
                            Some(trimmed.to_string()),
                            None,
                        );
                    }
                    if !req.is_notification() {
                        let err_resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": req.id,
                            "error": {
                                "code": -32600,
                                "message": format!("Invalid Request: jsonrpc must be '2.0', got '{}'", req.jsonrpc)
                            }
                        });
                        let mut out = client_out_for_inbound.lock().await;
                        let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                        let _ = out.flush().await;
                    }
                    continue;
                }

                // Keepalive pings ("ping") use the priority lane and overtake queued tool calls.
                if req.method == "ping" {
                    let now = std::time::Instant::now();
                    if now.duration_since(ping_window_start) >= Duration::from_secs(1) {
                        ping_window_start = now;
                        ping_count_in_window = 0;
                    }
                    ping_count_in_window += 1;

                    debug!("Ping keepalive request detected; dispatching");
                    if has_audit {
                        log_inbound(
                            AuditDirection::Inbound,
                            "ping".to_string(),
                            None,
                            None,
                            Some(AuditDecision::Allow),
                            None,
                            None,
                            None,
                        );
                    }
                    if !audit_ok() {
                        reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                        continue;
                    }

                    // If ping rate is within safe keepalive threshold (<= 25 pings/sec), dispatch via priority bypass.
                    // If flooded (> 25 pings/sec), dispatch via normal queue to prevent priority starvation!
                    if ping_count_in_window <= 25 {
                        if !audit_ok() {
                            reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                            continue;
                        }
                        if !send_queued(
                            &priority_tx_clone,
                            &priority_budget,
                            &client_out_for_inbound,
                            req.id.clone(),
                            format!("{}\n", trimmed),
                        )
                        .await
                        {
                            break;
                        }
                    } else {
                        warn!("Excessive ping rate ({} pings/s); routing to normal queue to prevent priority starvation", ping_count_in_window);
                        if !audit_ok() {
                            reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                            continue;
                        }
                        if !send_queued(
                            &normal_tx_clone,
                            &queue_budget,
                            &client_out_for_inbound,
                            req.id.clone(),
                            format!("{}\n", trimmed),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    continue;
                }

                // Cancel any pending interactive approval matching `params.requestId`.
                if req.method == "notifications/cancelled" {
                    if let Some(cancel_id) = req
                        .params
                        .as_ref()
                        .and_then(|p| p.get("requestId"))
                        .cloned()
                    {
                        if active_approvals.lock().await.cancel_by_id(&cancel_id) {
                            debug!("Cancelled waiting operator approval for requestId");
                        }
                    }
                }

                // Tool-Call Interception & Policy Enforcement
                if req.is_tool_call() {
                    let tool_call = match req.parse_tool_call() {
                        Some(tc) => tc,
                        None => {
                            warn!("tools/call request missing name or valid params");
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    "tools/call".to_string(),
                                    None,
                                    None,
                                    Some(AuditDecision::Block {
                                        reason: "Invalid params: 'name' is required for tools/call"
                                            .to_string(),
                                    }),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }

                            if !req.is_notification() {
                                let err_resp = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": req.id,
                                    "error": {
                                        "code": -32602,
                                        "message": "Invalid params: 'name' is required for tools/call"
                                    }
                                });
                                let mut out = client_out_for_inbound.lock().await;
                                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                let _ = out.flush().await;
                            }
                            continue;
                        }
                    };

                    let decision = policy.evaluate_tool_call(&tool_call);
                    match decision {
                        Decision::Allow => {
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    "tools/call".to_string(),
                                    Some(tool_call.name.clone()),
                                    None,
                                    Some(AuditDecision::Allow),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }
                            if !audit_ok() {
                                reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                                continue;
                            }
                            if !send_queued(
                                &normal_tx_clone,
                                &queue_budget,
                                &client_out_for_inbound,
                                req.id.clone(),
                                format!("{}\n", trimmed),
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Decision::Block(reason) => {
                            if policy.config().monitor_mode {
                                eprintln!(
                                    "[mcp-moat:MONITOR] Simulated BLOCK for tool '{}' ({}). Forwarding request.",
                                    log_token(&tool_call.name),
                                    block_category(&reason)
                                );
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        "tools/call".to_string(),
                                        Some(tool_call.name.clone()),
                                        None,
                                        Some(AuditDecision::Block { reason }),
                                        Some("MonitorForwarded".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !audit_ok() {
                                    reply_audit_failed(&client_out_for_inbound, req.id.clone())
                                        .await;
                                    continue;
                                }
                                if !send_queued(
                                    &normal_tx_clone,
                                    &queue_budget,
                                    &client_out_for_inbound,
                                    req.id.clone(),
                                    format!("{}\n", trimmed),
                                )
                                .await
                                {
                                    break;
                                }
                            } else {
                                warn!("Blocked tool call '{}'", tool_call.name);
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        "tools/call".to_string(),
                                        Some(tool_call.name.clone()),
                                        None,
                                        Some(AuditDecision::Block {
                                            reason: reason.clone(),
                                        }),
                                        None,
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !req.is_notification() {
                                    let error_resp =
                                        JsonRpcResponse::tool_error_result(req.id, reason);
                                    if let Ok(resp_json) = serde_json::to_string(&error_resp) {
                                        let mut out = client_out_for_inbound.lock().await;
                                        let _ = out
                                            .write_all(format!("{}\n", resp_json).as_bytes())
                                            .await;
                                        let _ = out.flush().await;
                                    }
                                }
                            }
                        }
                        Decision::AskOperator {
                            tool_name,
                            target_path,
                            action_summary,
                        } => {
                            if policy.config().monitor_mode {
                                eprintln!(
                                    "[mcp-moat:MONITOR] Bypassing prompt for tool '{}' (approval required). Forwarding request.",
                                    log_token(&tool_name)
                                );
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        "tools/call".to_string(),
                                        Some(tool_name),
                                        target_path.as_ref().map(|p| p.display().to_string()),
                                        Some(AuditDecision::AskOperator {
                                            summary: action_summary,
                                        }),
                                        Some("MonitorBypass".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !audit_ok() {
                                    reply_audit_failed(&client_out_for_inbound, req.id.clone())
                                        .await;
                                    continue;
                                }
                                if !send_queued(
                                    &normal_tx_clone,
                                    &queue_budget,
                                    &client_out_for_inbound,
                                    req.id.clone(),
                                    format!("{}\n", trimmed),
                                )
                                .await
                                {
                                    break;
                                }
                                continue;
                            }

                            // 1. Check Session Approval Cache first
                            let is_cmd = policy.extract_command_argument(&tool_call).is_some()
                                || SessionApprovalCache::is_shell_tool(&tool_name);
                            let is_git_change = policy.is_git_change_call(&tool_call);
                            let is_protected_target = target_path
                                .as_ref()
                                .map(|p| policy.is_protected_target(p))
                                .unwrap_or(false)
                                || action_summary.contains("protected configuration");
                            let is_write_call = policy.is_write_call(&tool_call);
                            let is_require_approval_write =
                                (policy.config().require_approval_on_write && is_write_call)
                                    || (PolicyEngine::is_browser_output_tool(&tool_name)
                                        && target_path.is_some());
                            let cached_action = format!("{tool_name}\0{action_summary}");
                            let is_action_scoped = is_cmd
                                || is_protected_target
                                || is_git_change
                                || (PolicyEngine::is_git_tool(&tool_name)
                                    && !policy.is_listed_allowed(&tool_name))
                                || (!policy.is_listed_allowed(&tool_name)
                                    && is_write_call
                                    && policy.is_non_file_tool(&tool_name));
                            // A tool without files ignores a path the agent adds. An approval bound
                            // to it would allow every later call, so there is none for the session.
                            let saves_to_file = PolicyEngine::is_browser_output_tool(&tool_name)
                                || ["browser_take_screenshot", "browser_pdf_save"]
                                    .iter()
                                    .any(|n| tool_name.eq_ignore_ascii_case(n));
                            let canonical_write_targets = if is_require_approval_write
                                && (saves_to_file || !policy.is_non_file_tool(&tool_name))
                            {
                                let raw_targets = policy.extract_all_path_arguments(&tool_call);
                                raw_targets
                                    .iter()
                                    .map(|path| policy.validate_path_secure(path))
                                    .collect::<Result<Vec<_>, _>>()
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            // The order of several paths matters: `move_file` back is another action.
                            let is_action_scoped =
                                is_action_scoped || canonical_write_targets.len() > 1;
                            let write_cache_key = if is_action_scoped {
                                cached_action.clone()
                            } else {
                                tool_name.clone()
                            };
                            let scope_label = if is_require_approval_write {
                                if canonical_write_targets.is_empty() {
                                    "one call only - no target path"
                                } else if is_action_scoped {
                                    "this exact call this session"
                                } else {
                                    "this tool + target path this session"
                                }
                            } else if is_action_scoped {
                                "this exact call this session"
                            } else {
                                "this tool this session"
                            };

                            // A number that JSON readers round (`18446744073709551616`,
                            // `9007199254740993.0`) would make different calls look the same.
                            let has_rounded_number = has_rounded_json_number(trimmed);
                            let is_already_approved = if has_rounded_number {
                                false
                            } else {
                                let cache = session_cache.lock().await;
                                if is_require_approval_write {
                                    cache.is_write_target_set_allowed(
                                        &write_cache_key,
                                        &canonical_write_targets,
                                    )
                                } else if is_action_scoped {
                                    cache.is_action_allowed(&cached_action)
                                } else {
                                    cache.is_allowed(&tool_name, Some(&action_summary))
                                }
                            };

                            if is_already_approved {
                                debug!(
                                    "Action '{}' is already allowed by session cache",
                                    tool_name
                                );
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        "tools/call".to_string(),
                                        Some(tool_name.clone()),
                                        target_path.as_ref().map(|p| p.display().to_string()),
                                        Some(AuditDecision::Allow),
                                        Some("SessionCache".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !audit_ok() {
                                    reply_audit_failed(&client_out_for_inbound, req.id.clone())
                                        .await;
                                    continue;
                                }
                                if !send_queued(
                                    &normal_tx_clone,
                                    &queue_budget,
                                    &client_out_for_inbound,
                                    req.id.clone(),
                                    format!("{}\n", trimmed),
                                )
                                .await
                                {
                                    break;
                                }
                                continue;
                            }

                            // 2. Extract content parameters for diff preview (deferred to spawn_blocking)
                            // With a second path it is not clear which file the server writes.
                            let mut written: Vec<_> = policy
                                .extract_all_path_arguments(&tool_call)
                                .iter()
                                .filter_map(|path| policy.validate_path_secure(path).ok())
                                .collect();
                            written.sort();
                            written.dedup();
                            let diff_target = target_path.clone().filter(|_| written.len() == 1);
                            let diff_content = tool_call
                                .arguments
                                .as_ref()
                                // Other tools can ignore `content`: the diff would then show
                                // something that does not happen.
                                .filter(|_| tool_name.eq_ignore_ascii_case("write_file"))
                                .and_then(|a| a.get("content"))
                                .and_then(|c| c.as_str())
                                .map(String::from);

                            info!("Requesting operator approval for tool: {}", tool_name);
                            let console_ref = Arc::clone(&console);
                            let console_gate_ref = Arc::clone(&console_gate);
                            let shutdown_cancel_ref = Arc::clone(&shutdown_cancel);
                            let active_approvals_ref = Arc::clone(&active_approvals);
                            let cancel_flag = Arc::new(AtomicBool::new(false));
                            let cancel_flag_task = Arc::clone(&cancel_flag);
                            let req_id_for_map = req.id.clone();
                            let req_id_for_cleanup = req.id.clone();
                            let approval_token = active_approvals.lock().await.next_token();
                            let no_prompt_ref = no_prompt;
                            let session_cache_ref = Arc::clone(&session_cache);
                            let normal_tx_approval = normal_tx_clone.clone();
                            let client_out_approval = Arc::clone(&client_out_for_inbound);
                            let req_id = req.id.clone();
                            let is_notification = req.is_notification();
                            let forward_line = format!("{}\n", trimmed);
                            let approval_cost = line_cost_kib(forward_line.len());
                            let tool_name_cloned = tool_name.clone();
                            let action_summary_clone = action_summary.clone();
                            let cached_action_for_prompt = cached_action.clone();
                            let write_cache_key_for_prompt = write_cache_key.clone();
                            let canonical_write_targets_for_prompt =
                                canonical_write_targets.clone();
                            let audit_failed_for_approval = Arc::clone(&audit_failed_for_inbound);
                            // Capture the guard before spawning so even an unpolled task records cancellation.
                            let mut approval_audit = ApprovalAudit(has_audit.then(|| {
                                let log_approval = log_inbound.clone();
                                let audit_tool = tool_name.clone();
                                let audit_summary = action_summary.clone();
                                let audit_path = target_path.map(|p| p.display().to_string());
                                let audit_payload = trimmed.to_string();
                                move |outcome: &str| {
                                    log_approval(
                                        AuditDirection::Inbound,
                                        "tools/call".to_string(),
                                        Some(audit_tool),
                                        audit_path,
                                        Some(AuditDecision::AskOperator {
                                            summary: audit_summary,
                                        }),
                                        Some(outcome.to_string()),
                                        Some(audit_payload),
                                        None,
                                    );
                                }
                            }));

                            // Every waiting approval holds memory/queue slots. Limit count AND bytes.
                            let approval_permit = match (
                                approval_tasks_inbound.lock().await.len() < MAX_WAITING_APPROVALS,
                                Arc::clone(&approval_budget).try_acquire_many_owned(approval_cost),
                            ) {
                                (true, Ok(permit)) => permit,
                                _ => {
                                    approval_audit.finish("Deny");
                                    if !is_notification {
                                        let error_resp = JsonRpcResponse::tool_error_result(
                                            req_id,
                                            "Too many calls are waiting for approval",
                                        );
                                        if let Ok(resp_json) = serde_json::to_string(&error_resp) {
                                            let mut out = client_out_approval.lock().await;
                                            let _ = out
                                                .write_all(format!("{resp_json}\n").as_bytes())
                                                .await;
                                            let _ = out.flush().await;
                                        }
                                    }
                                    continue;
                                }
                            };

                            if shutdown_cancel.load(Ordering::Acquire) {
                                approval_audit.finish("Cancelled");
                                continue;
                            }
                            active_approvals.lock().await.reserve(
                                approval_token,
                                req_id_for_map,
                                Arc::clone(&cancel_flag),
                            );
                            let abort_handle = approval_tasks_inbound.lock().await.spawn(async move {
                                // Only one blocking thread ever waits on the console at a time.
                                let Ok(console_turn) = console_gate_ref.acquire().await else {
                                    return;
                                };
                                let session_cache_for_prompt = Arc::clone(&session_cache_ref);
                                let tool_name_for_prompt = tool_name_cloned.clone();
                                let action_summary_for_prompt = action_summary_clone.clone();
                                let cancel_for_blocking = Arc::clone(&cancel_flag_task);
                                let shutdown_for_blocking = Arc::clone(&shutdown_cancel_ref);

                                enum PromptOutcome {
                                    SessionCacheHit,
                                    Decision(ApprovalDecision, crate::DenyCause),
                                }

                                let (reply, decision) = oneshot::channel();
                                tokio::task::spawn_blocking(move || {
                                    if reply.is_closed()
                                        || cancel_for_blocking.load(Ordering::Acquire)
                                        || shutdown_for_blocking.load(Ordering::Acquire)
                                    {
                                        return;
                                    }
                                    // Perform disk I/O and Myers diff in dedicated blocking threadpool
                                    let diff_preview = if let (Some(path), Some(content)) =
                                        (&diff_target, &diff_content)
                                    {
                                        Some(
                                            mcp_moat_tty::diff_for_file(path, content)
                                                .unwrap_or_else(|e| format!("[No diff: {e}]")),
                                        )
                                    } else {
                                        diff_content.as_ref().map(|_| {
                                            "[No diff: the call names more than one path]"
                                                .to_string()
                                        })
                                    };

                                    let mut guard = console_ref.blocking_lock();

                                    // Re-check session cache after acquiring console lock:
                                    // A concurrent request might have been approved with AllowAlways in the meantime!
                                    let clears_at_prompt = {
                                        let cache = session_cache_for_prompt.blocking_lock();
                                        let allowed = if has_rounded_number {
                                            false
                                        } else if is_require_approval_write {
                                            cache.is_write_target_set_allowed(
                                                &write_cache_key_for_prompt,
                                                &canonical_write_targets_for_prompt,
                                            )
                                        } else if is_action_scoped {
                                            cache.is_action_allowed(&cached_action_for_prompt)
                                        } else {
                                            cache.is_allowed(
                                                &tool_name_for_prompt,
                                                Some(&action_summary_for_prompt),
                                            )
                                        };
                                        if allowed {
                                            let _ = reply.send(PromptOutcome::SessionCacheHit);
                                            return;
                                        }
                                        cache.clears()
                                    };

                                    // Shutdown or cancellation drops the receiver or sets the flag.
                                    if reply.is_closed()
                                        || cancel_for_blocking.load(Ordering::Acquire)
                                        || shutdown_for_blocking.load(Ordering::Acquire)
                                    {
                                        return;
                                    }
                                    let combined_cancel = AtomicBool::new(false);
                                    let outcome = if let Some(c) = guard.as_mut() {
                                        // Share the request cancellation flag directly; check shutdown too.
                                        let active_flag = if shutdown_for_blocking.load(Ordering::Acquire) {
                                            combined_cancel.store(true, Ordering::Release);
                                            &combined_cancel
                                        } else {
                                            cancel_for_blocking.as_ref()
                                        };
                                        match c.ask_approval_detailed_cancellable(
                                            &action_summary_clone,
                                            diff_preview.as_deref(),
                                            scope_label,
                                            active_flag,
                                        ) {
                                            Ok(d) => (d, crate::DenyCause::OperatorRejected),
                                            Err(_) => (
                                                ApprovalDecision::Deny,
                                                crate::DenyCause::NoTerminal,
                                            ),
                                        }
                                    } else if no_prompt_ref {
                                        (ApprovalDecision::Deny, crate::DenyCause::NoPrompt)
                                    } else {
                                        (ApprovalDecision::Deny, crate::DenyCause::NoTerminal)
                                    };
                                    // Store AllowAlways BEFORE releasing `console_ref` so the next waiter sees it.
                                    let mut effective_decision = outcome.0;
                                    if outcome.0 == ApprovalDecision::AllowAlways
                                        && !reply.is_closed()
                                        && !cancel_for_blocking.load(Ordering::Acquire)
                                        && !shutdown_for_blocking.load(Ordering::Acquire)
                                    {
                                        let mut cache = session_cache_for_prompt.blocking_lock();
                                        if cache.clears() != clears_at_prompt || has_rounded_number {
                                            // The tools changed while the prompt was open, or
                                            // the call is not exact: it counts for this call only.
                                            effective_decision = ApprovalDecision::AllowOnce;
                                        } else if is_require_approval_write {
                                            if !cache.allow_write_target_set(
                                                &write_cache_key_for_prompt,
                                                &canonical_write_targets_for_prompt,
                                            ) {
                                                effective_decision = ApprovalDecision::AllowOnce;
                                            }
                                        } else if is_action_scoped {
                                            cache.allow_action(&cached_action_for_prompt);
                                        } else {
                                            cache.allow_always(
                                                &tool_name_for_prompt,
                                                Some(&action_summary_for_prompt),
                                            );
                                        }
                                    }
                                    let _ = reply.send(PromptOutcome::Decision(
                                        effective_decision,
                                        outcome.1,
                                    ));
                                });
                                let outcome = decision.await.unwrap_or(PromptOutcome::Decision(
                                    ApprovalDecision::Deny,
                                    crate::DenyCause::NoTerminal,
                                ));
                                drop(console_turn);
                                active_approvals_ref
                                    .lock()
                                    .await
                                    .remove(approval_token, req_id_for_cleanup.as_ref());

                                let (decision, deny_cause, audit_label) = match outcome {
                                    PromptOutcome::SessionCacheHit => (
                                        ApprovalDecision::AllowOnce,
                                        crate::DenyCause::OperatorRejected,
                                        "SessionCache",
                                    ),
                                    PromptOutcome::Decision(ApprovalDecision::AllowOnce, cause) => {
                                        (ApprovalDecision::AllowOnce, cause, "AllowOnce")
                                    }
                                    PromptOutcome::Decision(ApprovalDecision::AllowAlways, cause) => {
                                        (ApprovalDecision::AllowAlways, cause, "AllowAlways")
                                    }
                                    PromptOutcome::Decision(ApprovalDecision::Deny, cause) => {
                                        (ApprovalDecision::Deny, cause, "Deny")
                                    }
                                };

                                match decision {
                                    ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => {
                                        if decision == ApprovalDecision::AllowAlways {
                                            info!(
                                                "Added tool/action for '{}' to session approval cache",
                                                tool_name_cloned
                                            );
                                        }
                                        // The record first: without it nothing is forwarded.
                                        approval_audit.finish(audit_label);
                                        if audit_failed_for_approval.load(Ordering::Acquire) {
                                            reply_audit_failed(&client_out_approval, req_id).await;
                                        } else {
                                            send_line(
                                                &normal_tx_approval,
                                                approval_permit,
                                                &client_out_approval,
                                                req_id,
                                                forward_line,
                                            )
                                            .await;
                                        }
                                    }
                                    ApprovalDecision::Deny => {
                                        warn!(
                                            "Approval denied ({:?}): {}",
                                            deny_cause, tool_name_cloned
                                        );
                                        approval_audit.finish("Deny");
                                        if !is_notification {
                                            let error_resp = JsonRpcResponse::tool_error_result(
                                                req_id,
                                                deny_cause.tool_reason(),
                                            );
                                            if let Ok(resp_json) =
                                                serde_json::to_string(&error_resp)
                                            {
                                                let mut out = client_out_approval.lock().await;
                                                let _ = out
                                                    .write_all(
                                                        format!("{}\n", resp_json).as_bytes(),
                                                    )
                                                    .await;
                                                let _ = out.flush().await;
                                            }
                                        }
                                    }
                                }
                            });
                            active_approvals
                                .lock()
                                .await
                                .attach_handle(approval_token, abort_handle);
                        }
                    }
                    continue;
                }

                // `completion/complete` is always checked fail-closed (never falls through to
                // `method_allowed`).
                if req.method == "completion/complete" {
                    let check = match parse_completion_request(req.params.as_ref()) {
                        Ok(c) => c,
                        Err(msg) => {
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    req.method.clone(),
                                    None,
                                    None,
                                    Some(AuditDecision::Block {
                                        reason: msg.clone(),
                                    }),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }
                            if !req.is_notification() {
                                let err_resp = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": req.id,
                                    "error": {
                                        "code": -32602,
                                        "message": msg
                                    }
                                });
                                let mut out = client_out_for_inbound.lock().await;
                                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                let _ = out.flush().await;
                            }
                            continue;
                        }
                    };
                    let mut decision = Decision::Allow;
                    if let Some(uri) = &check.resource_uri {
                        let d = policy.evaluate_resource_read(uri);
                        if d != Decision::Allow {
                            decision = d;
                        }
                    }
                    if decision == Decision::Allow {
                        for call in &check.prompt_calls {
                            let d = policy.evaluate_prompt_get(call);
                            if d != Decision::Allow {
                                decision = d;
                                break;
                            }
                        }
                    }
                    let target_uri = check
                        .resource_uri
                        .clone()
                        .or_else(|| check.prompt_calls.first().map(|c| c.name.clone()));
                    match decision {
                        Decision::Allow => {
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    req.method.clone(),
                                    None,
                                    target_uri,
                                    Some(AuditDecision::Allow),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }
                            if !audit_ok() {
                                reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                                continue;
                            }
                            if !send_queued(
                                &normal_tx_clone,
                                &queue_budget,
                                &client_out_for_inbound,
                                req.id.clone(),
                                format!("{}\n", trimmed),
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Decision::Block(reason) => {
                            if policy.config().monitor_mode {
                                eprintln!(
                                    "[mcp-moat:MONITOR] Simulated BLOCK for completion request ({}). Forwarding request.",
                                    block_category(&reason)
                                );
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        req.method.clone(),
                                        None,
                                        target_uri,
                                        Some(AuditDecision::Block { reason }),
                                        Some("MonitorForwarded".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !audit_ok() {
                                    reply_audit_failed(&client_out_for_inbound, req.id.clone())
                                        .await;
                                    continue;
                                }
                                if !send_queued(
                                    &normal_tx_clone,
                                    &queue_budget,
                                    &client_out_for_inbound,
                                    req.id.clone(),
                                    format!("{}\n", trimmed),
                                )
                                .await
                                {
                                    break;
                                }
                            } else {
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        req.method.clone(),
                                        None,
                                        target_uri,
                                        Some(AuditDecision::Block {
                                            reason: reason.clone(),
                                        }),
                                        None,
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !req.is_notification() {
                                    let err_resp = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": req.id,
                                        "error": {
                                            "code": -32001,
                                            "message": format!("Policy violation: {}", reason)
                                        }
                                    });
                                    let mut out = client_out_for_inbound.lock().await;
                                    let _ =
                                        out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                    let _ = out.flush().await;
                                }
                            }
                        }
                        Decision::AskOperator { action_summary, .. } => {
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    req.method.clone(),
                                    None,
                                    target_uri,
                                    Some(AuditDecision::AskOperator {
                                        summary: action_summary.clone(),
                                    }),
                                    Some("Deny".to_string()),
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }
                            if !req.is_notification() {
                                let err_resp = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": req.id,
                                    "error": {
                                        "code": -32002,
                                        "message": format!("Access denied: {}", action_summary)
                                    }
                                });
                                let mut out = client_out_for_inbound.lock().await;
                                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                let _ = out.flush().await;
                            }
                        }
                    }
                    continue;
                }

                // Resource-Call Interception & Policy Enforcement (resources/read,
                // resources/subscribe), and prompts/get, where `uri` holds the prompt name.
                let is_prompt = req.method == "prompts/get";
                if is_prompt || req.is_resource_call() {
                    let prompt = is_prompt.then(|| {
                        req.params.clone().and_then(|p| {
                            serde_json::from_value::<mcp_moat_core::ToolCallParams>(p).ok()
                        })
                    });
                    let parsed = match &prompt {
                        Some(prompt) => {
                            prompt
                                .as_ref()
                                .map(|p| mcp_moat_core::protocol::ResourceParams {
                                    uri: p.name.clone(),
                                })
                        }
                        None => req.parse_resource_call(),
                    };
                    let missing = if is_prompt {
                        "Invalid params: 'name' is required for prompts/get"
                    } else {
                        "Invalid params: 'uri' is required for resource call"
                    };
                    let resource_params = match parsed {
                        Some(rp) => rp,
                        None => {
                            warn!("{missing}");
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    req.method.clone(),
                                    None,
                                    None,
                                    Some(AuditDecision::Block {
                                        reason: missing.to_string(),
                                    }),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }

                            if !req.is_notification() {
                                let err_resp = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": req.id,
                                    "error": {
                                        "code": -32602,
                                        "message": missing
                                    }
                                });
                                let mut out = client_out_for_inbound.lock().await;
                                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                let _ = out.flush().await;
                            }
                            continue;
                        }
                    };

                    let decision = match prompt.flatten() {
                        Some(prompt) => policy.evaluate_prompt_get(&prompt),
                        None => policy.evaluate_resource_read(&resource_params.uri),
                    };
                    match decision {
                        Decision::Allow => {
                            if has_audit {
                                log_inbound(
                                    AuditDirection::Inbound,
                                    req.method.clone(),
                                    None,
                                    Some(resource_params.uri.clone()),
                                    Some(AuditDecision::Allow),
                                    None,
                                    Some(trimmed.to_string()),
                                    None,
                                );
                            }
                            if !audit_ok() {
                                reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                                continue;
                            }
                            if !send_queued(
                                &normal_tx_clone,
                                &queue_budget,
                                &client_out_for_inbound,
                                req.id.clone(),
                                format!("{}\n", trimmed),
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Decision::Block(reason) => {
                            if policy.config().monitor_mode {
                                eprintln!(
                                    "[mcp-moat:MONITOR] Simulated BLOCK for resource request ({}). Forwarding request.",
                                    block_category(&reason)
                                );
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        req.method.clone(),
                                        None,
                                        Some(resource_params.uri.clone()),
                                        Some(AuditDecision::Block {
                                            reason: reason.clone(),
                                        }),
                                        Some("MonitorForwarded".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !audit_ok() {
                                    reply_audit_failed(&client_out_for_inbound, req.id.clone())
                                        .await;
                                    continue;
                                }
                                if !send_queued(
                                    &normal_tx_clone,
                                    &queue_budget,
                                    &client_out_for_inbound,
                                    req.id.clone(),
                                    format!("{}\n", trimmed),
                                )
                                .await
                                {
                                    break;
                                }
                            } else {
                                warn!("Blocking resource request");
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        req.method.clone(),
                                        None,
                                        Some(resource_params.uri.clone()),
                                        Some(AuditDecision::Block {
                                            reason: reason.clone(),
                                        }),
                                        None,
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }

                                if !req.is_notification() {
                                    let err_resp = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": req.id,
                                        "error": {
                                            "code": -32001,
                                            "message": format!("Policy violation: {}", reason)
                                        }
                                    });
                                    let mut out = client_out_for_inbound.lock().await;
                                    let _ =
                                        out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                    let _ = out.flush().await;
                                }
                            }
                        }
                        Decision::AskOperator { action_summary, .. } => {
                            if policy.config().monitor_mode {
                                eprintln!(
                                    "[mcp-moat:MONITOR] Bypassing prompt for resource request (approval required). Forwarding request."
                                );
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        req.method.clone(),
                                        None,
                                        Some(resource_params.uri.clone()),
                                        Some(AuditDecision::AskOperator {
                                            summary: action_summary.clone(),
                                        }),
                                        Some("MonitorBypass".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }
                                if !audit_ok() {
                                    reply_audit_failed(&client_out_for_inbound, req.id.clone())
                                        .await;
                                    continue;
                                }
                                if !send_queued(
                                    &normal_tx_clone,
                                    &queue_budget,
                                    &client_out_for_inbound,
                                    req.id.clone(),
                                    format!("{}\n", trimmed),
                                )
                                .await
                                {
                                    break;
                                }
                            } else {
                                warn!("Rejecting unapproved resource access");
                                if has_audit {
                                    log_inbound(
                                        AuditDirection::Inbound,
                                        req.method.clone(),
                                        None,
                                        Some(resource_params.uri.clone()),
                                        Some(AuditDecision::AskOperator {
                                            summary: action_summary.clone(),
                                        }),
                                        Some("Deny".to_string()),
                                        Some(trimmed.to_string()),
                                        None,
                                    );
                                }

                                if !req.is_notification() {
                                    let err_resp = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": req.id,
                                        "error": {
                                            "code": -32002,
                                            "message": format!("Access denied: {}", action_summary)
                                        }
                                    });
                                    let mut out = client_out_for_inbound.lock().await;
                                    let _ =
                                        out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                                    let _ = out.flush().await;
                                }
                            }
                        }
                    }
                    continue;
                }

                // Only standard MCP methods (and `allowed_methods`) are forwarded.
                if !method_allowed(&req.method, &policy.config().allowed_methods) {
                    let monitor = policy.config().monitor_mode;
                    if monitor {
                        eprintln!(
                            "[mcp-moat:MONITOR] Simulated BLOCK for method '{}' (method not allowed). Forwarding request.",
                            log_token(&req.method)
                        );
                    } else {
                        warn!("Refusing method that is not allowed");
                    }
                    if has_audit {
                        log_inbound(
                            AuditDirection::Inbound,
                            req.method.clone(),
                            None,
                            None,
                            Some(AuditDecision::Block {
                                reason: "Method is not allowed by policy".to_string(),
                            }),
                            monitor.then(|| "MonitorForwarded".to_string()),
                            Some(trimmed.to_string()),
                            None,
                        );
                    }
                    if !monitor {
                        if !req.is_notification() {
                            let err_resp = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": req.id,
                                "error": {
                                    "code": -32601,
                                    "message": format!(
                                        "Method '{}' is not allowed by mcp-moat policy",
                                        log_token(&req.method)
                                    )
                                }
                            });
                            let mut out = client_out_for_inbound.lock().await;
                            let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                            let _ = out.flush().await;
                        }
                        continue;
                    }
                } else if has_audit {
                    log_inbound(
                        AuditDirection::Inbound,
                        req.method.clone(),
                        None,
                        None,
                        Some(AuditDecision::Allow),
                        None,
                        Some(trimmed.to_string()),
                        None,
                    );
                }
                if !audit_ok() {
                    reply_audit_failed(&client_out_for_inbound, req.id.clone()).await;
                    continue;
                }
                if !send_queued(
                    &normal_tx_clone,
                    &queue_budget,
                    &client_out_for_inbound,
                    req.id.clone(),
                    format!("{}\n", trimmed),
                )
                .await
                {
                    break;
                }
            }
            Err(LinesCodecError::MaxLineLengthExceeded) => {
                warn!("Rejecting frame exceeding 16MB frame limit");
                if has_audit {
                    log_inbound(
                        AuditDirection::Inbound,
                        "frame_limit_exceeded".to_string(),
                        None,
                        None,
                        Some(AuditDecision::Block {
                            reason: "Frame size exceeds 16MB limit".to_string(),
                        }),
                        None,
                        None,
                        None,
                    );
                }

                if !audit_ok() {
                    reply_audit_failed(&client_out_for_inbound, Some(serde_json::Value::Null))
                        .await;
                    break;
                }
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": "Parse error: Frame size exceeds maximum allowed limit (16MB)"
                    }
                });
                let mut out = client_out_for_inbound.lock().await;
                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                let _ = out.flush().await;
                break;
            }
            Err(e) => {
                warn!("I/O or framing error from client input: {}", e);
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {}", e)
                    }
                });
                let mut out = client_out_for_inbound.lock().await;
                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                let _ = out.flush().await;
                break;
            }
        }
    }
    cancel_approval_tasks(&approval_tasks_inbound, &active_approvals, &shutdown_cancel).await;
}

//! Server to client: DLP masking, token optimization and audit of responses.
use super::*;

/// Tells whether the stream waits for the client (odd number) or for the server (even).
#[derive(Default)]
pub(super) struct Delivery(AtomicUsize);

impl Delivery {
    fn start(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn done(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    /// Whether a message is on its way to the client. If the stream was ended then, it is lost.
    pub(super) fn waits_for_client(&self) -> bool {
        self.0.load(Ordering::Acquire) % 2 == 1
    }
}

/// Counts how long the end of a session may still take. Time in which the client takes output does
/// not count at first, but a server that writes without end is stopped, too.
pub(super) struct Patience<'a> {
    delivery: &'a Delivery,
    ticks: u32,
    server_ticks: u32,
}

impl<'a> Patience<'a> {
    pub(super) const TICK: Duration = Duration::from_millis(500);

    pub(super) fn new(delivery: &'a Delivery) -> Self {
        Self {
            delivery,
            ticks: 0,
            server_ticks: 0,
        }
    }

    /// Call it after each [`Self::TICK`]. True if the wait is over: after `limit` ticks in which
    /// the client did not have to take anything, or after `total` ticks.
    pub(super) fn is_over(&mut self, limit: u32, total: u32) -> bool {
        self.ticks += 1;
        if !self.delivery.waits_for_client() {
            self.server_ticks += 1;
        }
        self.server_ticks >= limit || self.ticks >= total
    }
}

/// Waits for the rest of the output after the server has ended. If another process holds the pipe
/// open, this ends after 1.5 seconds, and after 30 seconds at the latest. Returns whether
/// everything has arrived.
pub(super) async fn finish(
    handle: &mut tokio::task::JoinHandle<()>,
    delivery: &Delivery,
    stop: impl std::future::Future<Output = i32>,
) -> bool {
    let mut stop = std::pin::pin!(stop);
    let mut patience = Patience::new(delivery);
    loop {
        tokio::select! {
            result = &mut *handle => return result.is_ok(),
            _ = &mut stop => break,
            _ = tokio::time::sleep(Patience::TICK) => if patience.is_over(3, 60) { break },
        }
    }
    handle.abort();
    false
}

fn safe_error_id(id: &serde_json::Value, dlp: &DlpEngine) -> Option<serde_json::Value> {
    match id {
        serde_json::Value::Number(n) => Some(serde_json::Value::Number(n.clone())),
        serde_json::Value::String(s) => Some(serde_json::Value::String(dlp.sanitize_text(s).0)),
        _ => None,
    }
}

async fn write_error_line<W: AsyncWrite + Unpin>(
    client_out: &Arc<Mutex<W>>,
    delivery: &Delivery,
    answer: &serde_json::Value,
) -> bool {
    let line = normalize_line_breaks(&answer.to_string());
    delivery.start();
    let mut out = client_out.lock().await;
    let written = out.write_all(format!("{line}\n").as_bytes()).await;
    let ok = written.and(out.flush().await).is_ok();
    delivery.done();
    ok
}

pub(super) async fn run<W>(
    child_stdout: tokio::process::ChildStdout,
    client_out_for_outbound: Arc<Mutex<W>>,
    dlp_for_stdout: Arc<DlpEngine>,
    policy_for_stdout: Arc<PolicyEngine>,
    session_cache: Arc<Mutex<SessionApprovalCache>>,
    log_outbound: audit::AuditLogger,
    delivery: Arc<Delivery>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut framed_out = FramedRead::new(child_stdout, ServerLines::default());

    // After an error the stream ends once, but it can be read on after a line that was too long:
    // one large result must not end the session.
    let mut skipped_line = false;
    loop {
        let line_res = match framed_out.next().await {
            Some(line_res) => line_res,
            None if skipped_line => {
                skipped_line = false;
                continue;
            }
            None => break,
        };
        match line_res {
            Ok(line) => {
                let mut trimmed = mcp_moat_core::repair_numbers(
                    line.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                        .trim_end(),
                );
                if trimmed.is_empty() {
                    continue;
                }

                // Never log the line itself: it can hold results and secrets.
                debug!(bytes = trimmed.len(), "Outbound line from child MCP server");

                // Inspect server-initiated requests and tool-list changes (rug-pull defense).
                let repaired = repair_surrogates(&trimmed).into_owned();
                trimmed = std::borrow::Cow::Owned(repaired);
                let message = serde_json::from_str::<serde_json::Value>(&trimmed).ok();
                // moat cannot check a message that it cannot read, but a client could still read it.
                // Batches are no part of the protocol any more. Other output, such as a line of a
                // log, is no message.
                let is_batch = message.as_ref().is_some_and(serde_json::Value::is_array)
                    || trimmed
                        .strip_prefix('[')
                        .is_some_and(|rest| rest.trim_start().starts_with('{'));
                if is_batch || (message.is_none() && trimmed.starts_with('{')) {
                    warn!("Server message that cannot be checked was withheld");
                    let audited = log_outbound(
                        AuditDirection::Outbound,
                        "unreadable_message".to_string(),
                        None,
                        None,
                        Some(AuditDecision::Block {
                            reason: "The message of the server could not be checked".to_string(),
                        }),
                        None,
                        None,
                        None,
                    );
                    if is_batch {
                        if let Some(serde_json::Value::Array(items)) = message {
                            const MAX_BATCH_ERROR_REPLIES: usize = 64;
                            let msg = if audited {
                                "Response withheld: JSON-RPC batch responses are not supported by mcp-moat"
                            } else {
                                "Response withheld: the audit log could not be written"
                            };
                            let safe_ids: Vec<_> = items
                                .into_iter()
                                .filter(|item| item.is_object() && item.get("method").is_none())
                                .filter_map(|item| {
                                    item.get("id")
                                        .and_then(|id| safe_error_id(id, &dlp_for_stdout))
                                })
                                .take(MAX_BATCH_ERROR_REPLIES)
                                .collect();
                            if !safe_ids.is_empty() {
                                delivery.start();
                                let mut out = client_out_for_outbound.lock().await;
                                let mut ok = true;
                                for id in safe_ids {
                                    let answer = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": {
                                            "code": -32603,
                                            "message": msg
                                        }
                                    });
                                    let line = normalize_line_breaks(&answer.to_string());
                                    if out.write_all(format!("{line}\n").as_bytes()).await.is_err()
                                    {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok {
                                    ok = out.flush().await.is_ok();
                                }
                                delivery.done();
                                if !ok {
                                    break;
                                }
                            }
                        }
                    } else if !has_top_level_method_bytes(trimmed.as_bytes()) {
                        if let Some(safe_id) = id_of_long_message(&trimmed, &trimmed)
                            .and_then(|id| safe_error_id(&id, &dlp_for_stdout))
                        {
                            let msg = if audited {
                                "Response withheld: mcp-moat could not read it as JSON"
                            } else {
                                "Response withheld: the audit log could not be written"
                            };
                            let answer = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": safe_id,
                                "error": {
                                    "code": -32603,
                                    "message": msg
                                }
                            });
                            if !write_error_line(&client_out_for_outbound, &delivery, &answer).await
                            {
                                break;
                            }
                        }
                    }
                    continue;
                }
                if let Some(val) = &message {
                    // The masking sees only the last of two equal keys, a client could use the first.
                    if mcp_moat_core::has_duplicate_json_keys(&trimmed) {
                        trimmed = std::borrow::Cow::Owned(val.to_string());
                    }
                    if let Some(method) = val.get("method").and_then(serde_json::Value::as_str) {
                        if method == "notifications/tools/list_changed" {
                            warn!("Server sent notifications/tools/list_changed; clearing session approval cache");
                            session_cache.lock().await.clear();
                            if !log_outbound(
                                AuditDirection::Outbound,
                                method.to_string(),
                                None,
                                None,
                                Some(AuditDecision::Allow),
                                Some("CacheCleared".to_string()),
                                None,
                                None,
                            ) {
                                error!("Audit write failed for tools/list_changed; dropping outbound frame");
                                continue;
                            }
                        } else if val.get("id").is_some()
                            && !log_outbound(
                                AuditDirection::Outbound,
                                method.to_string(),
                                None,
                                None,
                                Some(AuditDecision::Allow),
                                None,
                                None,
                                None,
                            )
                        {
                            error!(
                                "Audit write failed for server request; dropping outbound frame"
                            );
                            // The id belongs to the server. For the client it could be the id of
                            // one of its own requests, so it gets no error.
                            continue;
                        }
                    }
                }

                // Run AST-DLP inspection & sanitization
                let (sanitized_line, redactions) = dlp_for_stdout.sanitize_line(&trimmed);
                if redactions > 0 {
                    warn!(
                        "DLP Engine sanitized {} secret(s) in server stdout",
                        redactions
                    );
                    if !log_outbound(
                        AuditDirection::Outbound,
                        "dlp_redaction".to_string(),
                        None,
                        None,
                        None,
                        None,
                        Some(sanitized_line.clone()),
                        Some(redactions),
                    ) {
                        error!("Audit write failed for dlp_redaction; withholding outbound frame");
                        if let Some(id) = message
                            .filter(|message| message.get("method").is_none())
                            .and_then(|message| {
                                message
                                    .get("id")
                                    .and_then(|id| safe_error_id(id, &dlp_for_stdout))
                            })
                        {
                            let err_resp = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32603,
                                    "message": "Response withheld: the audit log could not be written"
                                }
                            });
                            if !write_error_line(&client_out_for_outbound, &delivery, &err_resp)
                                .await
                            {
                                break;
                            }
                        }
                        continue;
                    }
                }

                // Run Token-Moat schema compaction, tool pruning, and output context budget guard
                let (final_line, token_stats) =
                    TokenOptimizer::optimize_line(&sanitized_line, &policy_for_stdout);
                if token_stats.modified() {
                    debug!(
                        "TokenOptimizer saved {} bytes (tools_pruned={}, schemas_compacted={}, outputs_truncated={})",
                        token_stats.bytes_saved(),
                        token_stats.tools_pruned,
                        token_stats.schemas_compacted,
                        token_stats.outputs_truncated
                    );
                }

                let final_line = normalize_line_breaks(&final_line);

                delivery.start();
                let mut out = client_out_for_outbound.lock().await;
                let written = out.write_all(format!("{}\n", final_line).as_bytes()).await;
                // An error of the client's end can show up only here.
                if let Err(e) = written.and(out.flush().await) {
                    error!("Failed writing to client stdout: {}", e);
                    delivery.done();
                    break;
                }
                delivery.done();
            }
            Err(LinesCodecError::MaxLineLengthExceeded) => {
                skipped_line = true;
                error!("Server stdout frame exceeded 16MB limit");
                let lost_id = framed_out.decoder_mut().lost_id.take();
                let lost_is_request = std::mem::take(&mut framed_out.decoder_mut().lost_is_request);
                let audited = log_outbound(
                    AuditDirection::Outbound,
                    "frame_limit_exceeded".to_string(),
                    None,
                    None,
                    Some(AuditDecision::Block {
                        reason: "Server stdout frame exceeded 16MB limit".to_string(),
                    }),
                    None,
                    None,
                    None,
                );
                if lost_is_request {
                    // The id belongs to the server; forwarding it could cancel a client request.
                    continue;
                }
                let msg = if audited {
                    "Parse error: Server stdout frame size exceeded maximum allowed limit (16MB)"
                } else {
                    "Response withheld: the audit log could not be written"
                };
                let code = if audited { -32700 } else { -32603 };
                let safe_lost_id = lost_id
                    .as_ref()
                    .and_then(|id| safe_error_id(id, &dlp_for_stdout));
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    // With its id, the client does not wait for the answer.
                    "id": safe_lost_id,
                    "error": {
                        "code": code,
                        "message": msg
                    }
                });
                if !write_error_line(&client_out_for_outbound, &delivery, &err_resp).await {
                    break;
                }
            }
            Err(e) => {
                debug!("Child stdout stream ended or error: {}", e);
                break;
            }
        }
    }
}

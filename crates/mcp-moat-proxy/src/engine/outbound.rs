//! Server to client: DLP masking, token optimization and audit of responses.
use super::*;

pub(super) async fn run<W>(
    child_stdout: tokio::process::ChildStdout,
    client_out_for_outbound: Arc<Mutex<W>>,
    dlp_for_stdout: Arc<DlpEngine>,
    policy_for_stdout: Arc<PolicyEngine>,
    log_outbound: audit::AuditLogger,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut framed_out = FramedRead::new(
        child_stdout,
        LinesCodec::new_with_max_length(MAX_FRAME_LIMIT),
    );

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
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                // Never log the line itself: it can hold results and secrets.
                debug!(bytes = trimmed.len(), "Outbound line from child MCP server");

                // Run AST-DLP inspection & sanitization
                let (sanitized_line, redactions) = dlp_for_stdout.sanitize_line(trimmed);
                if redactions > 0 {
                    warn!(
                        "DLP Engine sanitized {} secret(s) in server stdout",
                        redactions
                    );
                    log_outbound(
                        AuditDirection::Outbound,
                        "dlp_redaction".to_string(),
                        None,
                        None,
                        None,
                        None,
                        Some(sanitized_line.clone()),
                        Some(redactions),
                    );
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

                let mut out = client_out_for_outbound.lock().await;
                if let Err(e) = out.write_all(format!("{}\n", final_line).as_bytes()).await {
                    error!("Failed writing to client stdout: {}", e);
                    break;
                }
                let _ = out.flush().await;
            }
            Err(LinesCodecError::MaxLineLengthExceeded) => {
                skipped_line = true;
                error!("Server stdout frame exceeded 16MB limit");
                log_outbound(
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

                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": "Parse error: Server stdout frame size exceeded maximum allowed limit (16MB)"
                    }
                });
                let mut out = client_out_for_outbound.lock().await;
                let _ = out.write_all(format!("{}\n", err_resp).as_bytes()).await;
                let _ = out.flush().await;
            }
            Err(e) => {
                debug!("Child stdout stream ended or error: {}", e);
                break;
            }
        }
    }
}

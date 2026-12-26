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

pub(super) async fn run<W>(
    child_stdout: tokio::process::ChildStdout,
    client_out_for_outbound: Arc<Mutex<W>>,
    dlp_for_stdout: Arc<DlpEngine>,
    policy_for_stdout: Arc<PolicyEngine>,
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
                    // With its id, the client does not wait for the answer.
                    "id": framed_out.decoder_mut().lost_id.take(),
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

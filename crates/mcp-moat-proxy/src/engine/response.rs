//! Error replies and block categories for requests moat answers itself.
use super::*;

/// Fixed violation category for monitor-mode diagnostics. The block reason itself can hold
/// client-supplied paths, so it is never printed.
pub(super) fn block_category(reason: &str) -> &'static str {
    if reason.contains("is hidden") {
        "hidden tool"
    } else if reason.contains("Read-only policy") {
        "read-only"
    } else if reason.contains("Unrecognized tool") {
        "unknown tool"
    } else if reason.contains("destructive command") || reason.contains("Blocked command") {
        "blocked command"
    } else if reason.contains("outside boundary") {
        "path outside allowed folder"
    } else {
        "policy violation"
    }
}

/// Answers a request that was not forwarded because the audit log could not be written.
/// A notification (`id` is `None`) gets no response.
pub(super) async fn reply_audit_failed<W: AsyncWrite + Unpin>(
    out: &Mutex<W>,
    id: Option<serde_json::Value>,
) {
    if let Some(id) = id {
        let resp = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32603,
                "message": "Request not forwarded: the audit log could not be written"
            }
        });
        let mut out = out.lock().await;
        let _ = out.write_all(format!("{}\n", resp).as_bytes()).await;
        let _ = out.flush().await;
    }
}

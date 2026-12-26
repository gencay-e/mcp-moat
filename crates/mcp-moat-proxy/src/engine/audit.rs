//! The session audit logger: serialized, acknowledged writes of hash-chained records.
use super::*;

/// Logs one audit record; returns false when the record could not be written.
pub(super) type AuditLogger = Arc<
    dyn Fn(
            AuditDirection,
            String,
            Option<String>,
            Option<String>,
            Option<AuditDecision>,
            Option<String>,
            Option<String>,
            Option<usize>,
        ) -> bool
        + Send
        + Sync,
>;

fn ends_without_newline(path: &std::path::Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let last_byte = || -> std::io::Result<u8> {
        let mut file = std::fs::File::open(path)?;
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        Ok(last[0])
    };
    last_byte().is_ok_and(|last| last != b'\n')
}

pub(super) fn logger(
    audit_path: Option<PathBuf>,
    audit_key: Option<std::ffi::OsString>,
    write_lock: Arc<std::sync::Mutex<()>>,
    audit_level: AuditLevel,
    dlp: Arc<DlpEngine>,
    audit_failed: Arc<AtomicBool>,
) -> AuditLogger {
    let chain_ref = std::sync::Mutex::new(AuditChain::with_key(
        crate::new_session_id("sess"),
        audit_key.map(std::ffi::OsString::into_encoded_bytes),
    ));
    let dlp_ref = dlp;
    let audit_failed_for_logger = audit_failed;

    Arc::new(
        move |direction: AuditDirection,
              method: String,
              tool_name: Option<String>,
              target_path: Option<String>,
              decision: Option<AuditDecision>,
              operator_decision: Option<String>,
              raw_payload: Option<String>,
              dlp_redactions: Option<usize>| {
            let audit_path = audit_path.clone();
            let write_lock = Arc::clone(&write_lock);
            let dlp_ref = Arc::clone(&dlp_ref);
            let Some(path) = audit_path else {
                return true;
            };
            if audit_failed_for_logger.load(Ordering::Acquire) {
                return false;
            }

            let should_log = method == "session_end" && direction == AuditDirection::Internal
                || match audit_level {
                    AuditLevel::Full => true,
                    AuditLevel::DecisionsOnly => decision.is_some(),
                    AuditLevel::ViolationsOnly => {
                        decision.as_ref().map(|d| d.is_violation()).unwrap_or(false)
                            || operator_decision.as_deref() == Some("Deny")
                            || dlp_redactions.unwrap_or(0) > 0
                    }
                };

            if !should_log {
                return true;
            }

            let dlp_payload = raw_payload.map(|p| {
                let (sanitized, _) = dlp_ref.sanitize_line(&p);
                sanitized
            });

            // Sanitize decision contents (Block reason, AskOperator summary) to prevent leaking secrets in audit log
            let sanitized_decision = decision.map(|d| match d {
                AuditDecision::Allow => AuditDecision::Allow,
                AuditDecision::Block { reason } => {
                    let (sanitized_reason, _) = dlp_ref.sanitize_text(&reason);
                    AuditDecision::Block {
                        reason: sanitized_reason,
                    }
                }
                AuditDecision::AskOperator { summary } => {
                    let (sanitized_summary, _) = dlp_ref.sanitize_text(&summary);
                    AuditDecision::AskOperator {
                        summary: sanitized_summary,
                    }
                }
            });

            let sanitized_target_path = target_path.map(|p| {
                let (sanitized, _) = dlp_ref.sanitize_text(&p);
                sanitized
            });

            let now_sec = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let timestamp = format!("{}Z", now_sec);

            let _write_guard = write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let event = {
                let mut chain = chain_ref.lock().unwrap_or_else(|e| e.into_inner());
                chain.create_event(
                    timestamp,
                    direction,
                    method,
                    tool_name,
                    sanitized_target_path,
                    sanitized_decision,
                    operator_decision,
                    dlp_payload,
                    dlp_redactions,
                )
            };
            if let Some(parent) = path.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    error!("Audit log directory could not be created: {}", e);
                    audit_failed_for_logger.store(true, Ordering::Release);
                    return false;
                }
            }
            let json_line = match serde_json::to_string(&event) {
                Ok(line) => line,
                Err(e) => {
                    error!("Audit event serialization failed: {}", e);
                    audit_failed_for_logger.store(true, Ordering::Release);
                    return false;
                }
            };
            let mut file = match std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                Ok(file) => file,
                Err(e) => {
                    error!("Audit log could not be opened: {}", e);
                    audit_failed_for_logger.store(true, Ordering::Release);
                    return false;
                }
            };
            // A full disk or a crash can leave half a record. It keeps its own line.
            let start = if ends_without_newline(&path) {
                "\n"
            } else {
                ""
            };
            if let Err(e) =
                std::io::Write::write_all(&mut file, format!("{start}{json_line}\n").as_bytes())
            {
                error!("Audit log write failed: {}", e);
                audit_failed_for_logger.store(true, Ordering::Release);
                return false;
            }
            if let Err(e) = std::io::Write::flush(&mut file) {
                error!("Audit log flush failed: {}", e);
                audit_failed_for_logger.store(true, Ordering::Release);
                return false;
            }
            true
        },
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_half_a_record_at_the_end() {
        let path = std::env::temp_dir().join(format!("moat-half-record-{}", std::process::id()));
        assert!(!super::ends_without_newline(&path));
        for (content, expected) in [("", false), ("{}\n", false), ("{}\n{\"a", true)] {
            std::fs::write(&path, content).unwrap();
            assert_eq!(super::ends_without_newline(&path), expected, "{content}");
        }
        std::fs::remove_file(&path).unwrap();
    }
}

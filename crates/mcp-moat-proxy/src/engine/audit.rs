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

const MAX_AUDIT_PAYLOAD_BYTES: usize = 4096;

fn truncate_audit_payload(mut text: String) -> String {
    if text.len() <= MAX_AUDIT_PAYLOAD_BYTES {
        return text;
    }
    let mut end = MAX_AUDIT_PAYLOAD_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str("...[truncated]");
    text
}

/// Masks and shortens a text for the log. The operator sees a call as `name [files] ({...})`: its
/// arguments are masked by their names, like the payload, so that short passwords count too.
fn clean(dlp: &DlpEngine, text: &str) -> String {
    let arguments = text.strip_suffix(')').and_then(|inner| {
        inner
            .match_indices("({")
            .map(|(at, _)| inner.split_at(at + 1))
            .find(|(_, json)| serde_json::from_str::<serde_json::Value>(json).is_ok())
    });
    truncate_audit_payload(match arguments {
        Some((before, json)) => {
            format!(
                "{}{})",
                dlp.sanitize_text(before).0,
                dlp.sanitize_line(json).0
            )
        }
        None => dlp.sanitize_text(text).0,
    })
}

fn file_ends_without_newline(file: &mut std::fs::File) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut last_byte = || -> std::io::Result<u8> {
        let len = file.seek(SeekFrom::End(0))?;
        if len == 0 {
            return Ok(b'\n');
        }
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        Ok(last[0])
    };
    last_byte().is_ok_and(|last| last != b'\n')
}

fn open_audit_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Refusing to follow symlink at audit log path",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Audit log path is not a regular file",
            ));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Audit log path is not a regular file",
        ));
    }
    Ok(file)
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
                            || matches!(
                                operator_decision.as_deref(),
                                Some("Deny" | "MonitorForwarded" | "MonitorBypass")
                            )
                            || dlp_redactions.unwrap_or(0) > 0
                    }
                };

            if !should_log {
                return true;
            }

            let dlp_payload = raw_payload.map(|p| {
                let (sanitized, _) = dlp_ref.sanitize_line(&p);
                truncate_audit_payload(sanitized)
            });

            // Sanitize decision contents (Block reason, AskOperator summary) to prevent leaking secrets in audit log
            let sanitized_decision = decision.map(|d| match d {
                AuditDecision::Allow => AuditDecision::Allow,
                AuditDecision::Block { reason } => AuditDecision::Block {
                    reason: clean(&dlp_ref, &reason),
                },
                AuditDecision::AskOperator { summary } => AuditDecision::AskOperator {
                    summary: clean(&dlp_ref, &summary),
                },
            });

            // These come from the client as well.
            let sanitized_target_path = target_path.map(|p| clean(&dlp_ref, &p));
            let method = clean(&dlp_ref, &method);
            let tool_name = tool_name.map(|name| clean(&dlp_ref, &name));

            let now_sec = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let timestamp = format!("{}Z", now_sec);

            let _write_guard = write_lock.lock().unwrap_or_else(|e| e.into_inner());
            if audit_failed_for_logger.load(Ordering::Acquire) {
                return false;
            }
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
            let mut file = match open_audit_file(&path) {
                Ok(file) => file,
                Err(e) => {
                    error!("Audit log could not be opened: {}", e);
                    audit_failed_for_logger.store(true, Ordering::Release);
                    return false;
                }
            };
            // A full disk or a crash can leave half a record. It keeps its own line.
            // Check on the same open file handle to prevent symlink-swap TOCTOU.
            let start = if file_ends_without_newline(&mut file) {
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
    fn masks_short_passwords_by_name_and_limits_the_size() {
        let dlp = super::DlpEngine::new();
        let call = r#"login [a ({b.txt] ({"password":"hunt3r2","note":"({x"})"#;
        for prefix in ["", "Command contains dangerous shell metacharacters: "] {
            let text = super::clean(&dlp, &format!("{prefix}{call}"));
            assert!(
                text.starts_with(&format!("{prefix}login [a ({{b.txt] (")),
                "{text}"
            );
            assert!(!text.contains("hunt3r2") && text.contains("({x"), "{text}");
        }
        let many = format!(r#"{}login({{"password":"sh0rt9"}})"#, "({".repeat(500));
        assert!(!super::clean(&dlp, &many).contains("sh0rt9"));
        let token = format!("ghp_{}", "a1B2".repeat(9));
        assert!(!super::clean(&dlp, &token).contains("a1B2"));
        let long = format!(r#"write_file({{"content":"{}"}})"#, "x".repeat(300_000));
        assert!(super::clean(&dlp, &long).len() < 5_000);
    }

    #[test]
    fn finds_half_a_record_at_the_end() {
        let path = std::env::temp_dir().join(format!("moat-half-record-{}", std::process::id()));
        for (content, expected) in [("", false), ("{}\n", false), ("{}\n{\"a", true)] {
            std::fs::write(&path, content).unwrap();
            let mut file = super::open_audit_file(&path).unwrap();
            assert_eq!(
                super::file_ends_without_newline(&mut file),
                expected,
                "{content}"
            );
        }
        std::fs::remove_file(&path).unwrap();
    }
}

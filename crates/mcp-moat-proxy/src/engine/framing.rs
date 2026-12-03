//! Line framing and child process plumbing: frame limit, pipes, exit codes, the child stdin writer.
use super::*;

pub(super) const MAX_FRAME_LIMIT: usize = 16 * 1024 * 1024; // 16 MB Frame-Limit

/// Returns the three piped child handles, or an error naming the missing one.
pub(super) fn require_child_pipes<I, O, E>(
    stdin: Option<I>,
    stdout: Option<O>,
    stderr: Option<E>,
) -> anyhow::Result<(I, O, E)> {
    let stdin = stdin.ok_or_else(|| anyhow::anyhow!("Failed to open child stdin"))?;
    let stdout = stdout.ok_or_else(|| anyhow::anyhow!("Failed to open child stdout"))?;
    let stderr = stderr.ok_or_else(|| anyhow::anyhow!("Failed to open child stderr"))?;
    Ok((stdin, stdout, stderr))
}

/// Short, printable form of a client-controlled string for log output (method names, ids).
/// Anything else is replaced, so a log line never carries free-form client text.
pub(super) fn log_token(value: &str) -> &str {
    if !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        value
    } else {
        "<other>"
    }
}

pub(super) fn log_id(id: &Option<serde_json::Value>) -> String {
    match id {
        None | Some(serde_json::Value::Null) => "none".to_string(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::String(s)) => log_token(s).to_string(),
        Some(_) => "<other>".to_string(),
    }
}

pub(super) fn get_exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
    }

    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

/// Writes queued lines to the child's stdin; the priority lane (pings) goes first.
pub(super) async fn write_child_stdin(
    child_stdin: tokio::process::ChildStdin,
    mut priority_rx: tokio::sync::mpsc::Receiver<String>,
    mut normal_rx: tokio::sync::mpsc::Receiver<String>,
) {
    let mut writer = child_stdin;
    loop {
        tokio::select! {
            biased;
            Some(line) = priority_rx.recv() => {
                if let Err(e) = writer.write_all(line.as_bytes()).await {
                    debug!("Failed writing priority ping to child stdin: {}", e);
                    break;
                }
                if let Err(e) = writer.flush().await {
                    debug!("Failed flushing priority ping to child stdin: {}", e);
                    break;
                }
            }
            Some(line) = normal_rx.recv() => {
                if let Err(e) = writer.write_all(line.as_bytes()).await {
                    debug!("Failed writing normal line to child stdin: {}", e);
                    break;
                }
                if let Err(e) = writer.flush().await {
                    debug!("Failed flushing normal line to child stdin: {}", e);
                    break;
                }
            }
            else => break,
        }
    }
}

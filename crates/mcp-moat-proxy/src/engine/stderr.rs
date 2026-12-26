//! Drains the server's stderr through DLP so a full pipe never blocks the server.
use super::*;

/// Output of the server that waits while an approval prompt is open.
const MAX_HELD: usize = 1024 * 1024;

pub(super) async fn drain<E>(
    child_stderr: tokio::process::ChildStderr,
    client_err: E,
    console: Arc<Mutex<Option<DirectConsole>>>,
    dlp_for_stderr: Arc<DlpEngine>,
    log_stderr: audit::AuditLogger,
) where
    E: AsyncWrite + Unpin + Send + 'static,
{
    let mut framed_err = FramedRead::new(child_stderr, LossyLines::new());
    let mut client_err = client_err;
    // Client and prompt often share one terminal. A prompt holds the console lock while it is
    // open. Output that arrives then is held back, so that it cannot cover or imitate the prompt.
    let mut held = String::new();
    let mut dropped = 0usize;

    // As in outbound.rs: after a line that was too long the stream ends once and can be read on.
    let mut skipped_line = false;
    loop {
        let line_res = tokio::select! {
            biased;
            line_res = framed_err.next() => line_res,
            _prompt_closed = console.lock(), if !held.is_empty() => {
                write_held(&mut client_err, &mut held, &mut dropped).await;
                continue;
            }
        };
        let line_res = match line_res {
            Some(line_res) => line_res,
            None if skipped_line => {
                skipped_line = false;
                continue;
            }
            None => break,
        };
        match line_res {
            Ok(line) => {
                let (sanitized_line, redactions) = dlp_for_stderr.sanitize_line(&plain_text(&line));
                if redactions > 0 {
                    warn!(
                        "DLP Engine sanitized {} secret(s) in server stderr",
                        redactions
                    );
                    log_stderr(
                        AuditDirection::Internal,
                        "stderr_dlp_redaction".to_string(),
                        None,
                        None,
                        None,
                        None,
                        Some(sanitized_line.clone()),
                        Some(redactions),
                    );
                }

                if held.is_empty() || held.len() + sanitized_line.len() < MAX_HELD {
                    held.push_str(&sanitized_line);
                    held.push('\n');
                } else {
                    dropped += 1;
                }
                if let Ok(_no_prompt) = console.try_lock() {
                    write_held(&mut client_err, &mut held, &mut dropped).await;
                }
            }
            Err(LinesCodecError::MaxLineLengthExceeded) => {
                skipped_line = true;
                warn!("Server stderr frame exceeded 16MB limit, draining line");
            }
            Err(e) => {
                debug!("Child stderr stream ended: {}", e);
                break;
            }
        }
    }
    if !held.is_empty() {
        // Not longer than the engine waits for this task when it shuts down.
        if let Ok(_no_prompt) =
            tokio::time::timeout(Duration::from_millis(100), console.lock()).await
        {
            write_held(&mut client_err, &mut held, &mut dropped).await;
        }
    }
}

async fn write_held<E: AsyncWrite + Unpin>(
    client_err: &mut E,
    held: &mut String,
    dropped: &mut usize,
) {
    if *dropped > 0 {
        held.push_str(&format!(
            "[mcp-moat] {dropped} more lines of the server were dropped during an approval prompt\n"
        ));
        *dropped = 0;
    }
    let write_and_flush = async {
        client_err.write_all(held.as_bytes()).await?;
        client_err.flush().await
    };
    match tokio::time::timeout(Duration::from_millis(100), write_and_flush).await {
        Ok(Ok(())) => {}
        // The caller goes on, so that the server never blocks on a full pipe.
        Ok(Err(e)) => debug!("Client stderr stream write failed: {}", e),
        Err(_) => {
            warn!("Client stderr pipe stalled (>100ms); dropping frame to prevent child stderr deadlock");
        }
    }
    held.clear();
}

/// Drops color codes (`ESC [ ... letter`) and replaces all other control and invisible characters.
/// They could hide a later prompt, for example by a change of the text color.
fn plain_text(line: &str) -> String {
    if line.bytes().all(|b| matches!(b, b' '..=b'~' | b'\t')) {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once("\u{1b}[") {
        out.push_str(before);
        let end = after.find(|c: char| !matches!(c, ' '..='?'));
        rest = match end {
            Some(end) if after[end..].starts_with(|c: char| matches!(c, '@'..='~')) => {
                &after[end + 1..]
            }
            _ => {
                out.push('?');
                after
            }
        };
    }
    out.push_str(rest);
    mcp_moat_tty::display_safe(&out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_has_no_control_characters() {
        assert_eq!(
            plain_text("\u{1b}[1;32mINFO\u{1b}[0m\tstärt"),
            "INFO\tstärt"
        );
        assert_eq!(plain_text("a\u{1b}[3J\u{1b}[2J\u{1b}[Hb"), "ab");
        assert_eq!(plain_text("a\rb\u{1b}cc\u{1b}]0;x\u{7}"), "a?b?cc?]0;x?");
        assert_eq!(plain_text("x\u{1b}["), "x?");
        assert_eq!(plain_text("x\u{1b}[ä\u{1b}[31"), "x?ä?31");
    }
}

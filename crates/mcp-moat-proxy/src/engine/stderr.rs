//! Drains the server's stderr through DLP so a full pipe never blocks the server.
use super::*;

pub(super) async fn drain<E>(
    child_stderr: tokio::process::ChildStderr,
    client_err: E,
    dlp_for_stderr: Arc<DlpEngine>,
    log_stderr: audit::AuditLogger,
) where
    E: AsyncWrite + Unpin + Send + 'static,
{
    let mut framed_err = FramedRead::new(
        child_stderr,
        LinesCodec::new_with_max_length(MAX_FRAME_LIMIT),
    );
    let mut client_err = client_err;

    while let Some(line_res) = framed_err.next().await {
        match line_res {
            Ok(line) => {
                let (sanitized_line, redactions) = dlp_for_stderr.sanitize_line(&line);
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

                let write_data = format!("{}\n", sanitized_line);
                let write_and_flush = async {
                    client_err.write_all(write_data.as_bytes()).await?;
                    client_err.flush().await
                };
                match tokio::time::timeout(Duration::from_millis(100), write_and_flush).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        debug!("Client stderr stream write failed: {}", e);
                        // Do not break: continuously drain child_stderr even if client_err is closed
                    }
                    Err(_) => {
                        warn!("Client stderr pipe stalled (>100ms); dropping frame to prevent child stderr deadlock");
                    }
                }
            }
            Err(LinesCodecError::MaxLineLengthExceeded) => {
                warn!("Server stderr frame exceeded 16MB limit, draining line");
            }
            Err(e) => {
                debug!("Child stderr stream ended: {}", e);
                break;
            }
        }
    }
}

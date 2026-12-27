//! Line framing and child process plumbing: frame limit, pipes, exit codes, the child stdin writer.
use super::*;

pub(super) const MAX_FRAME_LIMIT: usize = 16 * 1024 * 1024; // 16 MB Frame-Limit
/// Total queued bytes budget (64 MiB measured in 1 KiB units) across proxy lanes & approvals.
pub(super) const QUEUE_BUDGET_KIB: u32 = 64 * 1024;

pub(super) struct QueuedLine {
    pub line: String,
    pub _permit: tokio::sync::OwnedSemaphorePermit,
}

pub(super) fn line_cost_kib(bytes: usize) -> u32 {
    let kib = bytes.div_ceil(1024).max(1);
    u32::try_from(kib.min(QUEUE_BUDGET_KIB as usize)).unwrap_or(QUEUE_BUDGET_KIB)
}

/// Some servers and clients (Python `str.splitlines()`) also end a line at CR or a Unicode line
/// separator and would read part of a message as a second one. CR is only blank space in JSON; the
/// others are part of a text, so they are escaped and keep their meaning.
pub(super) fn normalize_line_breaks(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        match c {
            '\r' => out.push(' '),
            '\u{0085}' => out.push_str("\\u0085"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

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
    mut priority_rx: tokio::sync::mpsc::Receiver<QueuedLine>,
    mut normal_rx: tokio::sync::mpsc::Receiver<QueuedLine>,
) {
    let mut writer = child_stdin;
    loop {
        tokio::select! {
            biased;
            Some(item) = priority_rx.recv() => {
                if let Err(e) = writer.write_all(item.line.as_bytes()).await {
                    debug!("Failed writing priority ping to child stdin: {}", e);
                    break;
                }
                if let Err(e) = writer.flush().await {
                    debug!("Failed flushing priority ping to child stdin: {}", e);
                    break;
                }
            }
            Some(item) = normal_rx.recv() => {
                if let Err(e) = writer.write_all(item.line.as_bytes()).await {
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

/// Lines of any encoding. `LinesCodec` ends the stream at the first byte that is not UTF-8, for
/// example an umlaut that a Windows program writes to stderr. Such bytes become U+FFFD here.
pub(super) struct LossyLines(tokio_util::codec::AnyDelimiterCodec);

impl LossyLines {
    pub(super) fn new() -> Self {
        Self(tokio_util::codec::AnyDelimiterCodec::new_with_max_length(
            b"\n".to_vec(),
            Vec::new(),
            MAX_FRAME_LIMIT,
        ))
    }
}

fn to_line(
    chunk: Result<Option<tokio_util::bytes::Bytes>, tokio_util::codec::AnyDelimiterCodecError>,
) -> Result<Option<String>, LinesCodecError> {
    use tokio_util::codec::AnyDelimiterCodecError::*;
    match chunk {
        Ok(chunk) => Ok(chunk.map(|bytes| {
            let bytes = bytes.strip_suffix(b"\r").unwrap_or(&bytes);
            String::from_utf8_lossy(bytes).into_owned()
        })),
        Err(MaxChunkLengthExceeded) => Err(LinesCodecError::MaxLineLengthExceeded),
        Err(Io(error)) => Err(LinesCodecError::Io(error)),
    }
}

impl tokio_util::codec::Decoder for LossyLines {
    type Item = String;
    type Error = LinesCodecError;

    fn decode(
        &mut self,
        buf: &mut tokio_util::bytes::BytesMut,
    ) -> Result<Option<String>, LinesCodecError> {
        to_line(self.0.decode(buf))
    }

    fn decode_eof(
        &mut self,
        buf: &mut tokio_util::bytes::BytesMut,
    ) -> Result<Option<String>, LinesCodecError> {
        to_line(self.0.decode_eof(buf))
    }
}

/// Like [`LossyLines`], for the output of the server: of a line that is too long, it keeps the
/// start and the end, where the id of the message is.
#[derive(Default)]
pub(super) struct ServerLines {
    /// Bytes that hold no line break.
    seen: usize,
    skipped: Option<(Vec<u8>, Vec<u8>)>,
    pub(super) lost_id: Option<serde_json::Value>,
}

impl ServerLines {
    const EDGE: usize = 512;

    fn line(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes.strip_suffix(b"\r").unwrap_or(bytes)).into_owned()
    }

    /// Ends the line that is too long; `rest` are its last bytes so far.
    fn too_long(&mut self, rest: &[u8]) -> LinesCodecError {
        let (start, mut end) = self.skipped.take().unwrap_or_default();
        end.extend_from_slice(&rest[rest.len().saturating_sub(Self::EDGE)..]);
        self.lost_id = id_of_long_message(&Self::line(&start), &Self::line(&end));
        self.seen = 0;
        LinesCodecError::MaxLineLengthExceeded
    }
}

impl tokio_util::codec::Decoder for ServerLines {
    type Item = String;
    type Error = LinesCodecError;

    fn decode(
        &mut self,
        buf: &mut tokio_util::bytes::BytesMut,
    ) -> Result<Option<String>, LinesCodecError> {
        let found = buf[self.seen..].iter().position(|byte| *byte == b'\n');
        let length = found.map_or(buf.len(), |at| self.seen + at);
        if self.skipped.is_none() && length > MAX_FRAME_LIMIT {
            self.skipped = Some((buf[..Self::EDGE].to_vec(), Vec::new()));
        }
        if found.is_some() {
            let line = buf.split_to(length + 1);
            if self.skipped.is_some() {
                return Err(self.too_long(&line[..length]));
            }
            self.seen = 0;
            return Ok(Some(Self::line(&line[..length])));
        }
        self.seen = length;
        if let Some((_, end)) = &mut self.skipped {
            end.extend_from_slice(&buf[length.saturating_sub(Self::EDGE)..]);
            end.drain(..end.len().saturating_sub(Self::EDGE));
            buf.clear();
            self.seen = 0;
        }
        Ok(None)
    }

    fn decode_eof(
        &mut self,
        buf: &mut tokio_util::bytes::BytesMut,
    ) -> Result<Option<String>, LinesCodecError> {
        if let Some(line) = self.decode(buf)? {
            return Ok(Some(line));
        }
        if self.skipped.is_some() {
            return Err(self.too_long(&[]));
        }
        if buf.is_empty() {
            return Ok(None);
        }
        self.seen = 0;
        Ok(Some(Self::line(&buf.split())))
    }
}

#[cfg(test)]
mod lossy_lines_tests {
    use super::*;

    #[tokio::test]
    async fn bytes_that_are_not_utf8_do_not_end_the_stream() {
        let input: &[u8] = b"a\xfcb\r\n\xff\nlast";
        let lines: Vec<String> = FramedRead::new(input, LossyLines::new())
            .map(|line| line.unwrap())
            .collect()
            .await;
        assert_eq!(lines, ["a\u{fffd}b", "\u{fffd}", "last"]);
    }

    #[tokio::test]
    async fn a_line_that_is_too_long_leaves_its_id() {
        let long = "x".repeat(MAX_FRAME_LIMIT);
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"{long}\"}}\n{{}}\r\n{{\"result\":{{\"id\":1,\"t\":\"{long}\"}},\"jsonrpc\":\"2.0\",\"id\":\"b\"}}\n{{\"result\":{{\"t\":\"{long}\",\"id\":1}}}}\nend"
        );
        let mut lines = FramedRead::new(input.as_bytes(), ServerLines::default());
        let mut seen = Vec::new();
        let mut ended = false;
        loop {
            match lines.next().await {
                Some(Ok(line)) => seen.push(line),
                Some(Err(_)) => {
                    let id = lines.decoder_mut().lost_id.take();
                    seen.push(format!("lost {}", serde_json::json!(id)));
                    ended = true;
                }
                None if ended => ended = false,
                None => break,
            }
        }
        assert_eq!(seen, ["lost 7", "{}", "lost \"b\"", "lost null", "end"]);
    }
}

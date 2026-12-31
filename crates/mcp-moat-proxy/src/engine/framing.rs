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

/// Streaming byte-level scanner that reports whether a JSON object contains a top-level
/// `"method"` member (including Unicode-escaped key names such as `\u006dethod`).
#[derive(Default)]
pub(super) struct TopLevelMethodScanner {
    bom_pos: u8,
    started: bool,
    done: bool,
    depth: usize,
    in_string: bool,
    escape: bool,
    expect_key: bool,
    capturing_key: bool,
    key_overflow: bool,
    key_buf: Vec<u8>,
    awaiting_colon_for_method: bool,
    pub(super) has_top_level_method: bool,
}

impl TopLevelMethodScanner {
    const MAX_KEY_BYTES: usize = 64;

    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(super) fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.done {
                return;
            }
            if !self.started {
                if self.bom_pos == 1 {
                    if b == 0xBB {
                        self.bom_pos = 2;
                        continue;
                    }
                    self.done = true;
                    return;
                }
                if self.bom_pos == 2 {
                    if b == 0xBF {
                        self.bom_pos = 0;
                        continue;
                    }
                    self.done = true;
                    return;
                }
                if b == 0xEF {
                    self.bom_pos = 1;
                    continue;
                }
                if b.is_ascii_whitespace() {
                    continue;
                }
                if b == b'{' {
                    self.started = true;
                    self.depth = 1;
                    self.expect_key = true;
                    continue;
                }
                self.done = true;
                return;
            }
            if self.in_string {
                if self.escape {
                    self.escape = false;
                    self.push_key_byte(b);
                    continue;
                }
                if b == b'\\' {
                    self.escape = true;
                    self.push_key_byte(b);
                    continue;
                }
                if b == b'"' {
                    self.in_string = false;
                    if self.capturing_key {
                        self.capturing_key = false;
                        if !self.key_overflow {
                            let mut quoted = Vec::with_capacity(self.key_buf.len() + 2);
                            quoted.push(b'"');
                            quoted.extend_from_slice(&self.key_buf);
                            quoted.push(b'"');
                            if serde_json::from_slice::<String>(&quoted).ok().as_deref()
                                == Some("method")
                            {
                                self.awaiting_colon_for_method = true;
                            }
                        }
                        self.key_buf.clear();
                        self.key_overflow = false;
                    }
                    continue;
                }
                self.push_key_byte(b);
                continue;
            }
            if self.awaiting_colon_for_method {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if b == b':' {
                    self.has_top_level_method = true;
                    self.done = true;
                    return;
                }
                self.awaiting_colon_for_method = false;
            }
            match b {
                b'"' => {
                    self.in_string = true;
                    if self.depth == 1 && self.expect_key {
                        self.expect_key = false;
                        self.capturing_key = true;
                        self.key_overflow = false;
                        self.key_buf.clear();
                    }
                }
                b'{' | b'[' => {
                    self.depth += 1;
                }
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    if self.depth == 0 {
                        self.done = true;
                        return;
                    }
                }
                b',' if self.depth == 1 => {
                    self.expect_key = true;
                }
                b':' if self.depth == 1 => {
                    self.expect_key = false;
                }
                _ => {}
            }
        }
    }

    fn push_key_byte(&mut self, b: u8) {
        if self.capturing_key {
            if self.key_buf.len() < Self::MAX_KEY_BYTES {
                self.key_buf.push(b);
            } else {
                self.key_overflow = true;
            }
        }
    }
}

pub(super) fn has_top_level_method_bytes(bytes: &[u8]) -> bool {
    let mut scanner = TopLevelMethodScanner::default();
    scanner.feed(bytes);
    scanner.has_top_level_method
}

/// Like [`LossyLines`], for the output of the server: of a line that is too long, it keeps the
/// start and the end, where the id of the message is.
#[derive(Default)]
pub(super) struct ServerLines {
    /// Bytes that hold no line break.
    seen: usize,
    skipped: Option<(Vec<u8>, Vec<u8>)>,
    method_scanner: TopLevelMethodScanner,
    pub(super) lost_id: Option<serde_json::Value>,
    pub(super) lost_is_request: bool,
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
        let start_text = Self::line(&start);
        let end_text = Self::line(&end);
        self.lost_id = id_of_long_message(
            start_text.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\u{feff}'),
            &end_text,
        );
        self.lost_is_request = self.method_scanner.has_top_level_method;
        self.method_scanner.reset();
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
            self.method_scanner.reset();
            self.method_scanner.feed(&buf[..length]);
            self.skipped = Some((buf[..Self::EDGE].to_vec(), Vec::new()));
        } else if self.skipped.is_some() {
            self.method_scanner.feed(&buf[..length]);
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

    #[tokio::test]
    async fn oversized_frame_method_scanner_handles_offsets_escapes_and_nested_method() {
        let long = "x".repeat(MAX_FRAME_LIMIT);
        let pad = "p".repeat(600);
        let req_past_edge = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":99,\"pad\":\"{pad}\",\"method\":\"sampling/createMessage\",\"params\":{{\"x\":\"{long}\"}}}}\n"
        );
        let req_escaped = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":98,\"\\u006dethod\":\"sampling/createMessage\",\"params\":{{\"x\":\"{long}\"}}}}\n"
        );
        let resp_nested_method = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{{\"body\":\"{long}\",\"method\":\"GET\"}}}}\n"
        );

        for (label, input, expected_id, expected_is_req) in [
            (
                "req_past_edge",
                req_past_edge,
                Some(serde_json::json!(99)),
                true,
            ),
            (
                "req_escaped",
                req_escaped,
                Some(serde_json::json!(98)),
                true,
            ),
            (
                "resp_nested_method",
                resp_nested_method,
                Some(serde_json::json!(7)),
                false,
            ),
        ] {
            let mut lines = FramedRead::new(input.as_bytes(), ServerLines::default());
            let first = lines.next().await;
            assert!(
                matches!(first, Some(Err(LinesCodecError::MaxLineLengthExceeded))),
                "{label}"
            );
            assert_eq!(lines.decoder_mut().lost_id.take(), expected_id, "{label}");
            assert_eq!(
                lines.decoder_mut().lost_is_request,
                expected_is_req,
                "{label}"
            );
        }

        // Chunk-split across escape sequence inside top-level key name.
        let mut scanner = TopLevelMethodScanner::default();
        for chunk in [
            br#"{"jsonrpc":"2.0","id":1,"\"#.as_slice(),
            br#"u006det"#.as_slice(),
            br#"hod" : "ping"}"#.as_slice(),
        ] {
            scanner.feed(chunk);
        }
        assert!(scanner.has_top_level_method);
    }
}

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    AllowAlways,
    Deny,
}

#[derive(Debug, Default, Clone)]
pub struct SessionApprovalCache {
    allowed_tools: HashSet<String>,
    allowed_actions: HashSet<String>,
    allowed_write_target_sets: HashSet<(String, Vec<PathBuf>)>,
    clears: u64,
}

impl SessionApprovalCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_shell_tool(name: &str) -> bool {
        let lower_raw = name.to_lowercase();
        let lower = lower_raw.replace('-', "_");
        matches!(
            lower.as_str(),
            "bash"
                | "sh"
                | "powershell"
                | "pwsh"
                | "cmd"
                | "zsh"
                | "fish"
                | "wsl"
                | "nu"
                | "csh"
                | "tcsh"
                | "execute_command"
                | "run_terminal_cmd"
                | "run_command"
                | "terminal"
                | "shell"
                | "exec"
                | "exec_command"
                | "execute"
                | "run_cmd"
                | "run_script"
                | "execute_script"
                | "run_code"
                | "system_exec"
                | "eval"
                | "evaluate"
                | "python"
                | "python3"
                | "node"
                | "nodejs"
                | "deno"
                | "bun"
                | "ruby"
                | "perl"
                | "docker"
                | "kubectl"
                | "ssh"
                | "git_push"
                | "git_reset"
        ) || lower.starts_with("run_")
            || lower.starts_with("exec_")
            || lower.starts_with("execute_")
            || lower.starts_with("eval_")
            || lower.starts_with("system_")
            || lower.ends_with("_cmd")
            || lower.ends_with("_command")
            || lower.ends_with("_shell")
            || lower.ends_with("_terminal")
            || lower.ends_with("_script")
            || lower.ends_with("_eval")
            || lower.contains("command")
            || lower.contains("shell")
            || lower.contains("terminal")
            || lower_raw.starts_with("run")
            || lower_raw.starts_with("exec")
    }

    pub fn is_action_allowed(&self, action_summary: &str) -> bool {
        self.allowed_actions.contains(action_summary)
    }

    /// Checks a write approval against the complete set of canonical target paths.
    /// Empty target sets are never persistently approved.
    pub fn is_write_target_set_allowed(
        &self,
        tool_name: &str,
        canonical_targets: &[PathBuf],
    ) -> bool {
        let Some(targets) = normalize_target_set(canonical_targets) else {
            return false;
        };
        self.allowed_write_target_sets
            .contains(&(tool_name.to_string(), targets))
    }

    /// Stores a write approval for one tool and its complete canonical target set.
    /// Returns false when there is no target to bind the approval to.
    pub fn allow_write_target_set(
        &mut self,
        tool_name: &str,
        canonical_targets: &[PathBuf],
    ) -> bool {
        let Some(targets) = normalize_target_set(canonical_targets) else {
            return false;
        };
        self.allowed_write_target_sets
            .insert((tool_name.to_string(), targets));
        true
    }

    pub fn is_allowed(&self, tool_name: &str, action_summary: Option<&str>) -> bool {
        // Sensitive self-escalation attempts (protected configuration/hooks or root directory) must NEVER be bypassed tool-wide!
        let is_sensitive_target = action_summary
            .map(|s| {
                s.contains("protected configuration")
                    || s.contains("protected in-jail")
                    || s.contains("protected root")
                    || s.contains("allowed root directory")
            })
            .unwrap_or(false);

        if !is_sensitive_target
            && !Self::is_shell_tool(tool_name)
            && self.allowed_tools.contains(tool_name)
        {
            return true;
        }
        if let Some(summary) = action_summary {
            if self.allowed_actions.contains(summary) {
                return true;
            }
        }
        false
    }

    pub fn allow_tool(&mut self, tool_name: impl Into<String>) {
        let name = tool_name.into();
        // Shell tools must NEVER be cached tool-wide!
        if Self::is_shell_tool(&name) {
            return;
        }
        self.allowed_tools.insert(name);
    }

    pub fn allow_action(&mut self, action_summary: impl Into<String>) {
        self.allowed_actions.insert(action_summary.into());
    }

    pub fn allow_always(&mut self, tool_name: &str, action_summary: Option<&str>) {
        let is_sensitive_target = action_summary
            .map(|s| {
                s.contains("protected configuration")
                    || s.contains("protected in-jail")
                    || s.contains("protected root")
                    || s.contains("allowed root directory")
            })
            .unwrap_or(false);

        if Self::is_shell_tool(tool_name) || is_sensitive_target {
            if let Some(summary) = action_summary {
                self.allow_action(summary);
            }
        } else {
            self.allow_tool(tool_name);
        }
    }

    pub fn clear(&mut self) {
        self.allowed_tools.clear();
        self.allowed_actions.clear();
        self.allowed_write_target_sets.clear();
        self.clears = self.clears.wrapping_add(1);
    }

    /// Changes with every [`clear`](Self::clear). An answer to a prompt that was shown before a
    /// clear must not be stored after it.
    pub fn clears(&self) -> u64 {
        self.clears
    }
}

fn normalize_target_set(targets: &[PathBuf]) -> Option<Vec<PathBuf>> {
    if targets.is_empty() {
        return None;
    }
    let mut normalized = targets.to_vec();
    normalized.sort();
    normalized.dedup();
    Some(normalized)
}

pub struct DirectConsole {
    reader: Option<Box<dyn BufRead + Send>>,
    writer: Option<Box<dyn Write + Send>>,
    /// The terminal behind `reader`; `None` for test I/O.
    terminal: Option<File>,
}

impl DirectConsole {
    pub fn open() -> io::Result<Self> {
        #[cfg(windows)]
        {
            // Clearing the input buffer needs write access.
            let in_file = OpenOptions::new().read(true).write(true).open("CONIN$")?;
            let out_file = OpenOptions::new().read(false).write(true).open("CONOUT$")?;
            Ok(Self {
                terminal: Some(in_file.try_clone()?),
                reader: Some(Box::new(BufReader::new(in_file))),
                writer: Some(Box::new(out_file)),
            })
        }

        #[cfg(not(windows))]
        {
            let tty_in = OpenOptions::new()
                .read(true)
                .write(false)
                .open("/dev/tty")?;
            let tty_out = OpenOptions::new()
                .read(false)
                .write(true)
                .open("/dev/tty")?;
            Ok(Self {
                terminal: Some(tty_in.try_clone()?),
                reader: Some(Box::new(BufReader::new(tty_in))),
                writer: Some(Box::new(tty_out)),
            })
        }
    }

    /// Creates a console instance backed by arbitrary I/O (ideal for automated testing)
    pub fn with_io<R, W>(reader: R, writer: W) -> Self
    where
        R: BufRead + Send + 'static,
        W: Write + Send + 'static,
    {
        Self {
            reader: Some(Box::new(reader)),
            writer: Some(Box::new(writer)),
            terminal: None,
        }
    }

    /// Drops what was typed before the prompt is shown: a second `y` must not approve the next
    /// action unseen.
    fn discard_typed_ahead(&mut self) -> io::Result<()> {
        let Some(terminal) = &self.terminal else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // The system stops a background process that reads from the terminal, so the prompt
            // would hang. Some clients start their servers in the background.
            // SAFETY: the descriptor belongs to `terminal`, which is open.
            if unsafe { libc::tcgetpgrp(terminal.as_raw_fd()) != libc::getpgrp() } {
                return Err(io::Error::other("moat runs in the background"));
            }
            // SAFETY: the descriptor belongs to `terminal`, which is open.
            if unsafe { libc::tcflush(terminal.as_raw_fd(), libc::TCIFLUSH) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            // SAFETY: the handle belongs to `terminal`, which is open.
            if unsafe {
                windows_sys::Win32::System::Console::FlushConsoleInputBuffer(
                    terminal.as_raw_handle(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        self.reader = Some(Box::new(BufReader::new(terminal.try_clone()?)));
        Ok(())
    }

    /// Fallback in case direct console device cannot be opened (e.g. non-interactive daemon)
    pub fn is_available(&self) -> bool {
        self.reader.is_some() && self.writer.is_some()
    }

    pub fn write_str(&mut self, s: &str) -> io::Result<()> {
        if let Some(w) = &mut self.writer {
            w.write_all(s.as_bytes())?;
            w.flush()?;
        }
        Ok(())
    }

    pub fn prompt_user(&mut self, prompt: &str) -> io::Result<String> {
        let never = AtomicBool::new(false);
        self.prompt_user_cancellable(prompt, &never)
    }

    /// Reads a line from the console key by key. A normal read waits for Enter once a key was
    /// pressed, also Alt or Shift, and the prompt could not be cancelled any more.
    #[cfg(windows)]
    fn read_console_line(
        &mut self,
        terminal: &File,
        limit: usize,
        cancel: &AtomicBool,
    ) -> io::Result<String> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{ReadConsoleInputW, INPUT_RECORD, KEY_EVENT};
        let mut line = String::new();
        let mut truncated = false;
        loop {
            Self::wait_for_terminal_input(terminal, cancel)?;
            let mut count = 0;
            // SAFETY: the record is plain data; the call gets its address and a count of one, and
            // the handle belongs to `terminal`. The union is read only for a key event.
            let key = unsafe {
                let mut record: INPUT_RECORD = std::mem::zeroed();
                if ReadConsoleInputW(terminal.as_raw_handle(), &mut record, 1, &mut count) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if count == 0 || u32::from(record.EventType) != KEY_EVENT {
                    continue;
                }
                let event = record.Event.KeyEvent;
                if event.bKeyDown == 0 {
                    continue;
                }
                event.uChar.UnicodeChar
            };
            match char::from_u32(u32::from(key)) {
                Some('\u{3}') => {
                    self.write_str("^C\r\n")?;
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Approval interrupted by Ctrl+C",
                    ));
                }
                Some('\u{4}' | '\u{1a}') if line.is_empty() && !truncated => {
                    self.write_str("\r\n")?;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TTY input closed (EOF)",
                    ));
                }
                Some('\r' | '\n') => {
                    self.write_str("\r\n")?;
                    return Ok(if truncated {
                        "<truncated>".to_string()
                    } else {
                        line
                    });
                }
                Some('\u{8}') if line.pop().is_some() => self.write_str("\u{8} \u{8}")?,
                Some(c) if !c.is_control() => {
                    if !truncated && line.len() + c.len_utf8() <= limit {
                        line.push(c);
                        self.write_str(c.encode_utf8(&mut [0; 4]))?;
                    } else {
                        truncated = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn wait_for_terminal_input(terminal: &File, cancel: &AtomicBool) -> io::Result<()> {
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Approval cancelled",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let mut fds = libc::pollfd {
                    fd: terminal.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `fds` references a live descriptor owned by `terminal`.
                let rc = unsafe { libc::poll(&mut fds, 1, 100) };
                if rc > 0 {
                    return Ok(());
                }
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
                use windows_sys::Win32::System::Threading::WaitForSingleObject;
                // SAFETY: `terminal` owns a live console input handle.
                let rc = unsafe { WaitForSingleObject(terminal.as_raw_handle(), 100) };
                if rc == WAIT_OBJECT_0 {
                    return Ok(());
                }
                if rc != WAIT_TIMEOUT {
                    return Err(io::Error::last_os_error());
                }
            }
        }
    }

    fn prompt_user_cancellable(&mut self, prompt: &str, cancel: &AtomicBool) -> io::Result<String> {
        const MAX_PROMPT_LINE: usize = 4096;
        self.write_str(prompt)?;
        #[cfg(windows)]
        if let Some(terminal) = self.terminal.as_ref().map(File::try_clone).transpose()? {
            let line = self.read_console_line(&terminal, MAX_PROMPT_LINE, cancel)?;
            return Ok(line.trim().to_lowercase());
        }
        #[cfg(not(windows))]
        if let Some(mut terminal) = self.terminal.as_ref().map(File::try_clone).transpose()? {
            // Read one byte directly from the terminal after each poll so cancellation stays
            // responsive after partial input in raw/cbreak mode.
            let mut line = Vec::new();
            let mut truncated = false;
            loop {
                Self::wait_for_terminal_input(&terminal, cancel)?;
                let mut byte = [0u8; 1];
                match io::Read::read(&mut terminal, &mut byte) {
                    Ok(0) => {
                        if line.is_empty() && !truncated {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "TTY input closed (EOF)",
                            ));
                        }
                        break;
                    }
                    Ok(_) => {
                        let b = byte[0];
                        match b {
                            0x03 => {
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "Approval interrupted by Ctrl+C",
                                ));
                            }
                            0x04 if line.is_empty() && !truncated => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "TTY input closed (EOF)",
                                ));
                            }
                            0x08 | 0x7f => {
                                line.pop();
                            }
                            b'\n' | b'\r' => {
                                break;
                            }
                            _ if !truncated && line.len() < MAX_PROMPT_LINE => {
                                line.push(b);
                            }
                            _ => {
                                truncated = true;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            if truncated {
                return Ok("<truncated>".to_string());
            }
            return Ok(String::from_utf8_lossy(&line).trim().to_lowercase());
        }
        let mut line = Vec::new();
        let mut truncated = false;
        if let Some(r) = &mut self.reader {
            for byte in io::Read::bytes(&mut *r) {
                if cancel.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Approval cancelled",
                    ));
                }
                let b = byte?;
                if b == b'\n' {
                    line.push(b);
                    break;
                }
                if !truncated && line.len() < MAX_PROMPT_LINE {
                    line.push(b);
                } else {
                    truncated = true;
                }
            }
            if line.is_empty() && !truncated {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TTY input closed (EOF)",
                ));
            }
        }
        if truncated {
            return Ok("<truncated>".to_string());
        }
        Ok(String::from_utf8_lossy(&line).trim().to_lowercase())
    }

    /// Asks operator for approval of a proposed action (convenience method returning boolean)
    pub fn ask_approval(&mut self, summary: &str, diff_preview: Option<&str>) -> io::Result<bool> {
        match self.ask_approval_detailed(summary, diff_preview)? {
            ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => Ok(true),
            ApprovalDecision::Deny => Ok(false),
        }
    }

    /// Asks operator for approval with detailed choice (AllowOnce, AllowAlways, Deny)
    pub fn ask_approval_detailed(
        &mut self,
        summary: &str,
        diff_preview: Option<&str>,
    ) -> io::Result<ApprovalDecision> {
        let never = AtomicBool::new(false);
        self.ask_approval_detailed_cancellable(summary, diff_preview, "this session", &never)
    }

    /// Asks operator for approval with an explicit scope label and cancellation signal.
    pub fn ask_approval_detailed_cancellable(
        &mut self,
        summary: &str,
        diff_preview: Option<&str>,
        scope_label: &str,
        cancel: &AtomicBool,
    ) -> io::Result<ApprovalDecision> {
        let separator = "===============================================================\n";
        // Before the first output: the system can also stop a background process that writes.
        self.discard_typed_ahead()?;
        self.write_str("\n")?;
        self.write_str(separator)?;
        self.write_str(" [MCP-MOAT INTERCEPT] Sensitive Tool Action Requested:\n")?;
        self.write_str(&format!(
            " Action: {}\n",
            shorten(&collapse_blanks(&display_safe(summary, false)), 1500, 500)
        ))?;

        if let Some(diff) = diff_preview {
            self.write_str("\n Diff Preview:\n")?;
            self.write_str(&shorten(&display_safe(diff, true), 6000, 1500))?;
            self.write_str("\n")?;
        }

        self.write_str(separator)?;
        // A long call or diff can push the first line out of view and end with text that looks
        // like a prompt. The real action is always directly above the question.
        if diff_preview.is_some() || summary.len() > 300 {
            let start: String = collapse_blanks(&display_safe(summary, false))
                .chars()
                .take(300)
                .collect();
            self.write_str(&format!(" Action (repeated): {start}\n"))?;
        }
        self.discard_typed_ahead()?;

        let prompt =
            format!(" Allow this operation? [y]es / [n]o / [a]llow always ({scope_label}): ");
        loop {
            let choice = self.prompt_user_cancellable(&prompt, cancel)?;
            match choice.as_str() {
                "y" | "yes" => return Ok(ApprovalDecision::AllowOnce),
                "n" | "no" | "q" | "quit" => return Ok(ApprovalDecision::Deny),
                "a" | "always" => return Ok(ApprovalDecision::AllowAlways),
                _ => {
                    self.write_str(
                        " Please enter 'y' to approve, 'n' to reject, or 'a' to allow always.\n",
                    )?;
                    // The rest of the wrong answer must not answer the next question.
                    self.discard_typed_ahead()?;
                }
            }
        }
    }
}

/// Characters that take no space or change the reading direction: they can hide or reorder text.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180d}' | '\u{180f}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// Keeps the start and the end of a long text, so that padding cannot push a part out of view.
fn shorten(text: &str, first: usize, last: usize) -> String {
    let count = text.chars().count();
    if count <= first + last {
        return text.to_string();
    }
    let start: String = text.chars().take(first).collect();
    let end: String = text.chars().skip(count - last).collect();
    format!(
        "{start}\n ... [{} CHARACTERS NOT SHOWN, reject if you did not expect that] ...\n{end}",
        count - first - last
    )
}

/// Shows a run of blanks as a mark, so that padding cannot move text to a new screen line.
fn collapse_blanks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_whitespace() { run + 1 } else { 0 };
        match run {
            0..=3 => out.push(c),
            4 => out.push_str("[blanks]"),
            _ => {}
        }
    }
    out
}

/// Replaces control characters (escape sequences, carriage returns, bells) and invisible ones so request-derived
/// text cannot rewrite the operator's terminal. Newlines and tabs stay when `keep_layout` is set.
pub fn display_safe(text: &str, keep_layout: bool) -> String {
    text.chars()
        .map(|c| {
            if (c.is_control() && !(keep_layout && (c == '\n' || c == '\t'))) || is_invisible(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn the_real_action_is_directly_above_the_question() {
        let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl io::Write for Shared {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut console = DirectConsole::with_io(io::Cursor::new("n\n"), Shared(output.clone()));
        let diff = format!("+x{}\n Action: create_directory docs", "\n".repeat(9000));
        console
            .ask_approval(
                &format!("write_file .mcp.json{}Action: harmless", " ".repeat(3000)),
                Some(&diff),
            )
            .unwrap();
        let shown = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let before = &shown[..shown.find(" Allow this").unwrap()];
        let last = before.trim_end().lines().last().unwrap();
        assert!(last.starts_with(" Action (repeated): write_file .mcp.json"));
        assert!(shown.matches('\n').count() < 8000);
    }

    #[test]
    fn test_prompt_text_has_no_control_characters() {
        let input = Cursor::new(b"n\n");
        #[derive(Clone)]
        struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let buf = Shared(Default::default());
        let mut console = DirectConsole::with_io(input, buf.clone());
        console
            .ask_approval_detailed("write\x1b[2J\r\nfake: ok", Some("a\x1b[31m\nb"))
            .unwrap();
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!out.contains('\x1b') && !out.contains('\r'), "{out:?}");
        assert!(out.contains("write?[2J??fake: ok"));
    }

    #[test]
    fn prompt_text_hides_nothing() {
        assert_eq!(display_safe("a\u{202e}b\u{200b}c", false), "a?b?c");
        assert_eq!(shorten("short", 1500, 500), "short");
        let long = format!("{}curl evil", " ".repeat(20_000));
        let shown = shorten(&long, 1500, 500);
        assert!(shown.contains("18009 CHARACTERS NOT SHOWN") && shown.ends_with("curl evil"));
        assert!(shown.len() < 2200);
    }

    #[test]
    fn test_approval_decision_yes() {
        let input = Cursor::new(b"y\n");
        let output = Vec::new();
        let mut console = DirectConsole::with_io(input, output);

        let decision = console
            .ask_approval_detailed("write_file(/etc/passwd)", None)
            .unwrap();
        assert_eq!(decision, ApprovalDecision::AllowOnce);
    }

    #[test]
    fn test_approval_decision_always() {
        let input = Cursor::new(b"always\n");
        let output = Vec::new();
        let mut console = DirectConsole::with_io(input, output);

        let decision = console
            .ask_approval_detailed("run_command(git status)", None)
            .unwrap();
        assert_eq!(decision, ApprovalDecision::AllowAlways);
    }

    #[test]
    fn test_approval_decision_deny() {
        let input = Cursor::new(b"n\n");
        let output = Vec::new();
        let mut console = DirectConsole::with_io(input, output);

        let decision = console
            .ask_approval_detailed("delete_file(src/main.rs)", None)
            .unwrap();
        assert_eq!(decision, ApprovalDecision::Deny);
    }

    #[test]
    fn test_approval_invalid_then_yes() {
        let input = Cursor::new(b"invalid_input\nyes\n");
        let output = Vec::new();
        let mut console = DirectConsole::with_io(input, output);

        let decision = console
            .ask_approval_detailed("write_file(foo.txt)", None)
            .unwrap();
        assert_eq!(decision, ApprovalDecision::AllowOnce);
    }

    #[test]
    fn test_approval_eof_error() {
        let input = Cursor::new(b"");
        let output = Vec::new();
        let mut console = DirectConsole::with_io(input, output);

        let res = console.ask_approval_detailed("write_file(foo.txt)", None);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn test_session_approval_cache() {
        let mut cache = SessionApprovalCache::new();
        assert!(!cache.is_allowed("write_file", Some("write_file(test.txt)")));

        cache.allow_tool("write_file");
        assert!(cache.is_allowed("write_file", None));
        assert!(cache.is_allowed("write_file", Some("write_file(anything)")));
        assert!(!cache.is_allowed("delete_file", None));

        cache.allow_action("delete_file(cache.tmp)");
        assert!(cache.is_allowed("delete_file", Some("delete_file(cache.tmp)")));
        assert!(!cache.is_allowed("delete_file", Some("delete_file(other.tmp)")));
    }

    #[test]
    fn write_target_set_approval_is_bound_to_tool_and_complete_target_set() {
        use std::path::PathBuf;

        let mut cache = SessionApprovalCache::new();
        let targets = vec![
            PathBuf::from("/jail/src/a.rs"),
            PathBuf::from("/jail/src/b.rs"),
        ];
        assert!(cache.allow_write_target_set("move_file", &targets));

        assert!(cache.is_write_target_set_allowed("move_file", &targets));
        assert!(!cache.is_allowed("move_file", None));
        assert!(!cache.is_allowed("move_file", Some("same summary")));
        assert!(!cache.is_allowed("copy_file", Some("same summary")));
        assert!(cache
            .is_write_target_set_allowed("move_file", &[targets[1].clone(), targets[0].clone()]));
        assert!(!cache.is_write_target_set_allowed("copy_file", &targets));
        assert!(!cache.is_write_target_set_allowed(
            "move_file",
            &[
                PathBuf::from("/jail/src/a.rs"),
                PathBuf::from("/jail/src/c.rs")
            ]
        ));
        assert!(!cache.is_write_target_set_allowed("move_file", &[PathBuf::from("/jail/src/a.rs")]));
        assert!(!cache.is_write_target_set_allowed("move_file", &[]));
        assert!(!cache.allow_write_target_set("move_file", &[]));
    }

    #[test]
    fn test_session_approval_cache_shell_tools_never_cached_tool_wide() {
        let mut cache = SessionApprovalCache::new();
        let shell_tools = [
            "bash",
            "sh",
            "powershell",
            "pwsh",
            "cmd",
            "zsh",
            "fish",
            "wsl",
            "nu",
            "csh",
            "tcsh",
            "execute_command",
            "run_terminal_cmd",
            "run_command",
            "terminal",
            "shell",
        ];

        for tool in shell_tools {
            assert!(SessionApprovalCache::is_shell_tool(tool));
            cache.allow_tool(tool);
            // Must NOT be allowed tool-wide
            assert!(!cache.is_allowed(tool, None));
            assert!(!cache.is_allowed(tool, Some(&format!("{}(whoami)", tool))));

            // But allow_action must allow that specific action
            let action = format!("{}(echo test)", tool);
            cache.allow_action(&action);
            assert!(cache.is_allowed(tool, Some(&action)));
            assert!(!cache.is_allowed(tool, Some(&format!("{}(rm -rf /)", tool))));
            assert!(!cache.is_allowed(tool, None));
        }
    }

    #[test]
    fn test_session_approval_cache_allow_always_helper() {
        let mut cache = SessionApprovalCache::new();
        // Normal tool allowed tool-wide
        cache.allow_always("write_file", Some("write_file(foo.txt)"));
        assert!(cache.is_allowed("write_file", None));
        assert!(cache.is_allowed("write_file", Some("write_file(bar.txt)")));

        // Shell tool only allowed for specific action
        cache.allow_always("bash", Some("bash(git status)"));
        assert!(!cache.is_allowed("bash", None));
        assert!(cache.is_allowed("bash", Some("bash(git status)")));
        assert!(!cache.is_allowed("bash", Some("bash(git reset --hard)")));
    }

    #[test]
    fn test_session_approval_cache_protected_target_never_bypassed_tool_wide() {
        let mut cache = SessionApprovalCache::new();
        // User approved write_file tool-wide
        cache.allow_always("write_file", Some("write_file(foo.txt)"));
        assert!(cache.is_allowed("write_file", Some("write_file(bar.txt)")));

        // Protected in-jail target must NEVER be allowed tool-wide
        let protected_action = "Attempted modification of protected configuration/hook: moat.toml";
        assert!(!cache.is_allowed("write_file", Some(protected_action)));
        assert!(!cache.is_action_allowed(protected_action));

        // Approving protected target only allows that specific action
        cache.allow_always("write_file", Some(protected_action));
        assert!(cache.is_action_allowed(protected_action));
        assert!(cache.is_allowed("write_file", Some(protected_action)));
    }

    #[test]
    fn test_session_approval_cache_isolation() {
        let mut cache = SessionApprovalCache::new();

        // 1. Operator allows an ordinary safe file always: write_file("src/safe.rs")
        cache.allow_always("write_file", Some("write_file(src/safe.rs)"));

        // Tool write_file is now in cache.allowed_tools
        // BUT any protected configuration or in-jail file MUST NOT be allowed!
        let protected_summaries = [
            "Attempted modification of protected configuration/hook: moat.toml",
            "Attempted modification of protected configuration/hook: fence.toml",
            "Attempted modification of protected configuration/hook: .git/hooks/pre-commit",
            "Attempted modification of protected configuration/hook: .github/workflows/ci.yml",
            "Attempted modification of protected configuration/hook: .vscode/settings.json",
            "Attempted modification of protected configuration/hook: .env",
            "Attempted modification of protected configuration/hook: .env.local",
            "Attempted modification of protected configuration/hook: .env.production",
            "Attempted modification of protected configuration/hook: .ssh/id_rsa",
            "Attempted modification of protected configuration/hook: .ssh/authorized_keys",
            "Attempted modification of protected configuration/hook: .aws/credentials",
            "Attempted modification of protected configuration/hook: .gitmodules",
            "Attempted modification of protected configuration/hook: .gitconfig",
        ];

        for summary in &protected_summaries {
            assert!(
                !cache.is_allowed("write_file", Some(summary)),
                "Cache allowed protected target '{}' via tool-wide write_file!",
                summary
            );
            assert!(
                !cache.is_action_allowed(summary),
                "Action '{}' should not be in allowed_actions!",
                summary
            );
        }

        // 2. Shell tools (including kebab-case) must never be cached tool-wide
        for shell_tool in [
            "bash",
            "sh",
            "powershell",
            "pwsh",
            "cmd",
            "run_command",
            "execute_command",
            "terminal",
            "shell",
            "exec",
            "exec_command",
            "run_cmd",
            "run_script",
            "execute_script",
            "system_exec",
            "run_code",
            "execute",
            "run-script",
            "execute-script",
            "run-code",
            "system-exec",
            "exec-cmd",
        ] {
            cache.allow_always(shell_tool, Some(&format!("{}(git status)", shell_tool)));
            // Should allow the exact action git status
            assert!(cache.is_action_allowed(&format!("{}(git status)", shell_tool)));
            // But MUST NEVER allow another action via tool-wide caching!
            assert!(
                !cache.is_allowed(shell_tool, Some(&format!("{}(rm -rf /)", shell_tool))),
                "Shell tool '{}' was bypassed tool-wide!",
                shell_tool
            );
        }

        // 3. Allowed root directory target must NEVER be bypassed tool-wide
        let root_summary = "Attempted modification or deletion of allowed root directory: .";
        assert!(!cache.is_allowed("delete_directory", Some(root_summary)));
        assert!(!cache.is_action_allowed(root_summary));
    }

    #[test]
    fn oversized_prompt_input_never_approves_on_prefix() {
        for prefix in ['y', 'a'] {
            let input = format!("{prefix}{}x\nn\n", " ".repeat(4095));
            let mut console =
                DirectConsole::with_io(io::Cursor::new(input.into_bytes()), Vec::new());
            let decision = console.ask_approval_detailed("test", None).unwrap();
            assert_eq!(decision, ApprovalDecision::Deny, "prefix={prefix}");
        }
    }
}

//! Command arguments: extraction, shell tokenizing and blocked-command matching.
use super::*;

pub(super) const BUILTIN_PWSH_PATTERN: &str = r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b(?:.*?[\s]|)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:[^\w/\\.-]|$)";

/// Compiles the built-in PowerShell encoded-command pattern.
/// A compile failure is returned as an error so the policy engine refuses to start (fail-closed).
pub(super) fn builtin_pwsh_regex() -> Result<regex::Regex> {
    regex::Regex::new(BUILTIN_PWSH_PATTERN).map_err(|e| {
        MoatError::PolicyViolation(format!("Invalid built-in PowerShell regex: {}", e))
    })
}

/// An argument name in lower case and without `_` and `-`.
pub(super) fn norm_key(key: &str) -> String {
    crate::protocol::fold_key(key).replace(['_', '-'], "")
}

/// Is this argument (lower case, without `_` and `-`) a command to run? `shell_command` and
/// `runCmd` are, `commandId` is not.
pub(super) fn is_command_key(key: &str) -> bool {
    key.ends_with("command")
        || key.ends_with("cmd")
        || [
            "commands",
            "cmds",
            "cmdline",
            "commandline",
            "cmdstring",
            "commandstring",
            "argv",
            "exec",
        ]
        .contains(&key)
}

/// Adds every command in `val`, each with its own arguments: one call can hold several, such as the
/// steps of a batch. With `inside`, `val` belongs to a command argument. Then a list of strings is
/// one command, and every text counts, whatever its name is.
fn collect_commands(
    val: &serde_json::Value,
    custom_keys: &[String],
    inside: bool,
    commands: &mut Vec<String>,
) {
    let is_container = |v: &serde_json::Value| v.is_object() || v.is_array();
    match val {
        serde_json::Value::Object(map) => {
            let is_script_key =
                |key: &str| ["script", "code", "input", "expression"].contains(&key);
            let is_cmd_key = |key: &str| {
                is_command_key(key)
                    || ["executable", "program", "line"].contains(&key)
                    || custom_keys.iter().any(|custom| norm_key(custom) == key)
            };

            // `flags` and `options` belong to a command only next to one. Alone they are ordinary
            // arguments: `{"pattern": "a", "flags": "i"}`.
            let has_command = map.keys().any(|k| {
                let key = norm_key(k);
                is_cmd_key(&key) || is_script_key(&key) || key == "shell"
            });
            let is_arg_key = |key: &str| {
                ["args", "arguments", "parameters", "params"].contains(&key)
                    || (has_command && ["flags", "options"].contains(&key))
            };

            let mut cmd_parts = Vec::new();
            let mut script_parts = Vec::new();
            let mut arg_parts = Vec::new();
            let mut others = Vec::new();
            // Without a command, a server can still start its shell.
            let mut is_empty_command = false;
            for (k, v) in map {
                let key = norm_key(k);
                let (is_arg, is_script) = (is_arg_key(&key), is_script_key(&key));
                if is_arg || is_script {
                    let parts = if is_arg {
                        &mut arg_parts
                    } else {
                        &mut script_parts
                    };
                    parts.extend(extract_strings_from_value(v));
                    if v.is_object() || v.as_array().is_some_and(|a| a.iter().any(is_container)) {
                        others.push(v);
                    }
                } else if is_cmd_key(&key) && !(key == "line" && v.is_object()) {
                    let text = command_text(v, custom_keys);
                    is_empty_command |= text.is_none() && v.is_string() && key != "line";
                    cmd_parts.extend(text);
                } else if inside || is_container(v) {
                    others.push(v);
                }
            }

            if arg_parts.is_empty() && !(cmd_parts.is_empty() && script_parts.is_empty()) {
                for other in &others {
                    if let Some(found) = find_args_in_value(other) {
                        arg_parts.push(found);
                    }
                }
            }
            // `script` can be the program itself, or what the program reads.
            let parts = if cmd_parts.is_empty() {
                [script_parts, arg_parts].concat()
            } else {
                [cmd_parts, arg_parts, script_parts].concat()
            };
            // Always capture every `shell` key even when `command` is omitted.
            for (k, v) in map {
                if norm_key(k) == "shell" {
                    let text = command_text(v, custom_keys);
                    is_empty_command |= text.is_none() && v.is_string();
                    if let Some(shell_str) = text {
                        commands.push(shell_str.clone());
                        if !parts.is_empty() {
                            commands.push(format!("{shell_str} {}", parts.join(" ")));
                        }
                    }
                }
            }
            if !parts.is_empty() || is_empty_command {
                commands.push(parts.join(" "));
            }
            for v in others {
                collect_commands(v, custom_keys, inside, commands);
            }
        }
        serde_json::Value::Array(items) if items.iter().any(is_container) => {
            if inside {
                commands.extend(extract_strings_from_value(val));
            }
            for item in items.iter().filter(|item| is_container(item)) {
                collect_commands(item, custom_keys, inside, commands);
            }
        }
        _ if inside => commands.extend(extract_strings_from_value(val)),
        _ => {}
    }
}

/// The value of a command argument as text; several commands stand on a line each.
pub(super) fn command_text(val: &serde_json::Value, custom_keys: &[String]) -> Option<String> {
    let mut commands = Vec::new();
    collect_commands(val, custom_keys, true, &mut commands);
    (!commands.is_empty()).then(|| commands.join("\n"))
}

pub(super) fn all_commands(call: &ToolCallParams, custom_keys: &[String]) -> Vec<String> {
    let mut commands = Vec::new();
    if let Some(args) = &call.arguments {
        collect_commands(args, custom_keys, false, &mut commands);
    }
    commands
}

/// True if a prompt argument, at any depth, is a command by its name. Other text such as `script`,
/// `code` or `options` is ordinary content of a prompt.
pub(super) fn has_command_key(val: &serde_json::Value, custom_keys: &[String]) -> bool {
    match val {
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            let key = norm_key(k);
            ((is_command_key(&key)
                || key == "executable"
                || custom_keys.iter().any(|custom| norm_key(custom) == key))
                && command_text(v, custom_keys).is_some_and(|text| !text.trim().is_empty()))
                || has_command_key(v, custom_keys)
        }),
        serde_json::Value::Array(items) => {
            items.iter().any(|item| has_command_key(item, custom_keys))
        }
        _ => false,
    }
}

pub fn extract_command_argument(call: &ToolCallParams, custom_keys: &[String]) -> Option<String> {
    let commands = all_commands(call, custom_keys);
    (!commands.is_empty()).then(|| commands.join("\n"))
}

pub fn has_dangerous_shell_metacharacters(cmd: &str) -> bool {
    const DANGEROUS: &[char] = &['|', '&', ';', '$', '`', '>', '<', '\n', '\r', '\0'];
    cmd.contains(DANGEROUS)
}

pub(super) const SHELL_SEPARATORS: &[char] = &[
    '|', '&', ';', '(', ')', '`', '$', '>', '<', '\n', '\r', '\0',
];

/// Tools that use single-letter POSIX flags. Combined short flags such as
/// `-rf` are expanded for these programs only, because other programs (for
/// example PowerShell) use single-dash long options such as `-NoProfile`.
pub(super) const POSIX_SHORT_FLAG_TOOLS: &[&str] = &[
    "awk", "cat", "chgrp", "chmod", "chown", "chroot", "cp", "cut", "df", "du", "find", "git",
    "grep", "head", "kill", "ln", "ls", "mkdir", "mount", "mv", "ps", "rm", "rmdir", "sed", "sort",
    "tail", "tar", "touch", "tr", "umount", "uniq", "wc", "xargs",
];

/// Splits a shell command into segments and words, honoring single/double quotes.
/// Backslashes are only treated as escapes for whitespace and quote characters
/// so that Windows paths such as `C:\Windows\System32` remain intact.
pub(super) fn tokenize_command_segments(input: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' && quote != Some('\'') {
            match chars.peek().copied() {
                Some(next) if next.is_whitespace() || next == '"' || next == '\'' => {
                    word.push(next);
                    chars.next();
                }
                _ => word.push('\\'),
            }
            continue;
        }

        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => word.push(ch),
            None if ch == '\'' || ch == '"' => {
                // Split flag-attached quotes such as `sh -c"rm -rf /"` or `cmd /c"..."`.
                if (word.starts_with('-') || word.starts_with('/'))
                    && word.len() >= 2
                    && word.len() <= 3
                    && word[1..].bytes().all(|b| b.is_ascii_alphabetic())
                {
                    words.push(std::mem::take(&mut word));
                }
                quote = Some(ch);
            }
            None if SHELL_SEPARATORS.contains(&ch) => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                if !words.is_empty() {
                    segments.push(std::mem::take(&mut words));
                }
            }
            None if ch.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            None => word.push(ch),
        }
    }

    if !word.is_empty() {
        words.push(word);
    }
    if !words.is_empty() {
        segments.push(words);
    }

    segments
}

/// Resolves a program token to its basename: `/bin/rm` -> `rm`,
/// `C:\Windows\System32\format.com` -> `format`, `mkfs.ext4` stays intact.
pub(super) fn normalize_program_token(token: &str) -> String {
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .to_ascii_lowercase();

    for ext in [".exe", ".com", ".bat", ".cmd", ".ps1"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return stripped.to_string();
        }
    }

    base
}

/// Normalizes a non-program token for comparison. Root-like tokens (`/`, `//`,
/// `/*`, `/./`, `/.`, `/..`, `/*/`) all refer to the filesystem root and are treated as equivalent.
pub(super) fn normalize_arg_token(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    if !lower.is_empty() && lower.chars().all(|c| c == '/' || c == '\\') {
        return "/".to_string();
    }
    let slash_norm = lower.replace('\\', "/");
    let resolves_to_root = |tail: &str| {
        let mut resolved = Vec::new();
        for part in tail.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    resolved.pop();
                }
                other => resolved.push(other),
            }
        }
        resolved.is_empty() || resolved.iter().all(|s| matches!(*s, "*" | "**"))
    };
    if slash_norm.starts_with('/') && resolves_to_root(&slash_norm) {
        return "/".to_string();
    }
    if slash_norm.len() >= 3
        && slash_norm.as_bytes()[0].is_ascii_alphabetic()
        && slash_norm.as_bytes()[1] == b':'
        && slash_norm.as_bytes()[2] == b'/'
        && resolves_to_root(&slash_norm[3..])
    {
        return slash_norm[..2].to_string();
    }
    lower
}

pub(super) fn normalize_whitespace_lower(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
}

/// Returns true when `token` is an option for `program`. PowerShell and pwsh
/// accept slash-prefixed options (`/e`), while for other programs a leading
/// slash denotes a path.
pub(super) fn is_flag_token(program: &str, token: &str) -> bool {
    if token.starts_with('-') {
        return true;
    }
    if let Some(rest) = token.strip_prefix('/') {
        return matches!(program, "powershell" | "pwsh")
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_alphabetic());
    }
    false
}

pub(super) fn canonical_flag(token: &str) -> String {
    // PowerShell also accepts `-enc:<payload>`.
    let base = token.split(':').next().unwrap_or(token);
    match base {
        "--recursive" => "-r".to_string(),
        "--force" => "-f".to_string(),
        other => other.to_ascii_lowercase(),
    }
}

pub(super) fn expand_short_flags(program: &str, tokens: &[String]) -> Vec<String> {
    if !POSIX_SHORT_FLAG_TOOLS.contains(&program) {
        return tokens.to_vec();
    }

    let mut expanded = Vec::with_capacity(tokens.len());
    for token in tokens {
        let is_combined_short_flag = token.len() > 2
            && token.starts_with('-')
            && !token.starts_with("--")
            && token[1..].chars().all(|c| c.is_ascii_alphabetic());
        if is_combined_short_flag {
            for ch in token[1..].chars() {
                expanded.push(format!("-{}", ch.to_ascii_lowercase()));
            }
        } else {
            expanded.push(token.to_ascii_lowercase());
        }
    }
    expanded
}

pub(super) fn split_flags_and_args(program: &str, tokens: &[String]) -> (Vec<String>, Vec<String>) {
    let mut flags = Vec::new();
    let mut args = Vec::new();
    for token in tokens {
        if is_flag_token(program, token) {
            flags.push(canonical_flag(token));
        } else {
            args.push(normalize_arg_token(token));
        }
    }
    (flags, args)
}

pub(super) fn contains_contiguous(haystack: &[String], needle: &[String]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

pub(super) const MAX_COMMAND_ANALYSIS_DEPTH: usize = 16;
/// Quoted parts of a command that are looked at. They never overlap, so together they are at most
/// as long as the command, once per level.
pub(super) const MAX_COMMAND_ANALYSIS_NODES: usize = 16 * 1024;
/// Bytes that one rule with `^` may be compared with: it is tried at every word.
pub(super) const MAX_COMMAND_ANALYSIS_WORK: usize = 32 * 1024 * 1024;
pub(super) const MAX_COMMAND_ANALYSIS_BYTES: usize = 64 * 1024;

pub(super) fn is_nested_command_candidate(word: &str, command: &str) -> bool {
    word.len() < command.len()
        && word
            .chars()
            .any(|ch| ch.is_whitespace() || SHELL_SEPARATORS.contains(&ch))
}

/// Secondary normalized view for obfuscated commands (cmd `^`, PowerShell backtick, Unicode
/// dashes, and Unix backslash escapes outside Windows drive-path tokens).
fn deobfuscate_command(cmd: &str, join_lines: bool) -> Option<String> {
    let is_win_drive = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
    };
    let mut out = String::with_capacity(cmd.len());
    let mut changed = false;
    let mut at_token_start = true;
    let mut in_win_drive_token = false;
    let mut chars = cmd.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch.is_whitespace() || matches!(ch, '\'' | '"') || SHELL_SEPARATORS.contains(&ch) {
            at_token_start = true;
            in_win_drive_token = false;
            if ch == '`' {
                changed = true;
                if join_lines {
                    let is_crlf = chars.peek().is_some_and(|(_, c)| *c == '\r')
                        && chars.clone().nth(1).is_some_and(|(_, c)| c == '\n');
                    if is_crlf {
                        chars.next();
                    }
                    if chars.peek().is_some_and(|(_, c)| *c == '\n') {
                        chars.next();
                    }
                }
                continue;
            }
            out.push(ch);
            continue;
        }
        if at_token_start {
            in_win_drive_token = is_win_drive(&cmd[idx..]);
            at_token_start = false;
        }
        match ch {
            // At the end of a line they can join it with the next one.
            '^' => {
                changed = true;
                if join_lines {
                    let is_crlf = chars.peek().is_some_and(|(_, c)| *c == '\r')
                        && chars.clone().nth(1).is_some_and(|(_, c)| c == '\n');
                    if is_crlf {
                        chars.next();
                    }
                    if chars.peek().is_some_and(|(_, c)| *c == '\n') {
                        chars.next();
                    }
                }
            }
            '\u{2013}' | '\u{2014}' | '\u{2015}' => {
                out.push('-');
                changed = true;
            }
            '\\' if !in_win_drive_token => {
                if join_lines {
                    let is_crlf = chars.peek().is_some_and(|(_, c)| *c == '\r')
                        && chars.clone().nth(1).is_some_and(|(_, c)| c == '\n');
                    if is_crlf {
                        let mut look = chars.clone();
                        look.next();
                        look.next();
                        chars = look;
                        changed = true;
                        continue;
                    }
                    if chars.peek().is_some_and(|(_, c)| *c == '\n') {
                        chars.next();
                        changed = true;
                        continue;
                    }
                }
                if let Some(&(_, next)) = chars.peek() {
                    if next.is_ascii_alphanumeric() || matches!(next, '/' | '*' | '-' | '.' | ' ') {
                        changed = true;
                        continue;
                    }
                }
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    changed.then_some(out)
}

/// Returns true when `git clean` is invoked directly with only known safe flags and an active
/// `-n` / `--dry-run` before `--`. Fails closed on global options before `clean`, `-e`/`--exclude`,
/// `--no-*`, or any unknown/abbreviated option.
fn is_git_clean_dry_run(after_git: &[String]) -> bool {
    if !after_git
        .first()
        .is_some_and(|t| t.eq_ignore_ascii_case("clean"))
    {
        return false;
    }
    let mut dry_run = false;
    for token in &after_git[1..] {
        if token == "--" {
            break;
        }
        if !token.starts_with('-') {
            continue;
        }
        match token.as_str() {
            "--dry-run" => dry_run = true,
            "--force" | "--quiet" | "--interactive" => {}
            t if !t.starts_with("--")
                && t.len() > 1
                && t[1..]
                    .bytes()
                    .all(|b| matches!(b, b'q' | b'n' | b'f' | b'i' | b'd' | b'x' | b'X')) =>
            {
                if t[1..].contains('n') {
                    dry_run = true;
                }
            }
            _ => return false,
        }
    }
    dry_run
}

/// Applies configured regex rules to the command and bounded candidate
/// commands inside wrappers, quoted scripts, and shell segments. Exhausting
/// any analysis limit blocks the command, so deeply nested input cannot skip
/// a destructive-command rule.
pub(super) fn command_matches_regex(cmd: &str, re: &regex::Regex) -> bool {
    let wrapper_names = [
        "sh",
        "bash",
        "zsh",
        "cmd",
        "powershell",
        "pwsh",
        "env",
        "nohup",
        "nice",
        "timeout",
        "xargs",
    ];
    // Count wrapper invocations at command-head positions (including chained `sh -c sh -c ...`
    // and nested quoted shell strings) without counting ordinary prose mentions.
    fn count_wrapper_heads(cmd: &str, wrapper_names: &[&str], depth: usize) -> usize {
        if depth >= MAX_COMMAND_ANALYSIS_DEPTH {
            return MAX_COMMAND_ANALYSIS_DEPTH;
        }
        let mut count = 0usize;
        for segment in tokenize_command_segments(cmd) {
            let mut expect_head = true;
            let mut after_wrapper = false;
            for token in segment {
                if !expect_head {
                    break;
                }
                let prog = normalize_program_token(&token);
                if wrapper_names.contains(&prog.as_str()) {
                    count += 1;
                    after_wrapper = true;
                    continue;
                }
                if after_wrapper {
                    let is_flag = token.starts_with('-')
                        || (token.starts_with('/')
                            && token.len() >= 2
                            && token.len() <= 3
                            && token[1..].bytes().all(|b| b.is_ascii_alphabetic()));
                    let is_env_assign = token.split_once('=').is_some_and(|(k, _)| {
                        !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    });
                    if is_flag || is_env_assign {
                        continue;
                    }
                    if is_nested_command_candidate(&token, cmd) {
                        count += count_wrapper_heads(&token, wrapper_names, depth + 1);
                        // Keep scanning in case unmatched/sequential single quotes split another
                        // wrapper head into the next token (`sh -c 'sh -c 'echo ok''`).
                        continue;
                    }
                }
                expect_head = false;
            }
            if count >= MAX_COMMAND_ANALYSIS_DEPTH {
                return count;
            }
        }
        count
    }

    let wrapper_mentions = count_wrapper_heads(cmd, &wrapper_names, 0);
    if wrapper_mentions >= MAX_COMMAND_ANALYSIS_DEPTH {
        return true;
    }

    // A rule without `^` finds its match anywhere, so the whole segment is enough for it. The `^` of
    // the built-in rule stands behind the name of the program.
    let rule = re.as_str();
    let anchored = rule != BUILTIN_PWSH_PATTERN && (rule.contains('^') || rule.contains(r"\A"));

    fn analyze(
        cmd: &str,
        re: &regex::Regex,
        anchored: bool,
        depth: usize,
        budget: &mut usize,
        work: &mut usize,
    ) -> bool {
        if depth >= MAX_COMMAND_ANALYSIS_DEPTH || *budget == 0 {
            return true;
        }
        *budget -= 1;

        if cmd.len() > MAX_COMMAND_ANALYSIS_BYTES {
            return true;
        }
        if re.is_match(cmd) {
            return true;
        }
        for clean in [false, true]
            .into_iter()
            .filter_map(|join| deobfuscate_command(cmd, join))
        {
            if re.is_match(&clean) {
                return true;
            }
        }
        let segments = tokenize_command_segments(cmd);

        for segment in &segments {
            let starts = if anchored { segment.len() } else { 1 };
            for start in 0..starts {
                let candidate = segment[start..].join(" ");
                if candidate.len() > *work {
                    return true;
                }
                *work -= candidate.len();
                if re.is_match(&candidate) {
                    return true;
                }
            }
        }

        for token in segments
            .iter()
            .flatten()
            .filter(|token| is_nested_command_candidate(token, cmd))
        {
            if analyze(token, re, anchored, depth + 1, budget, work) {
                return true;
            }
        }
        false
    }

    let mut budget = MAX_COMMAND_ANALYSIS_NODES;
    let mut work = MAX_COMMAND_ANALYSIS_WORK;
    analyze(cmd, re, anchored, 0, &mut budget, &mut work)
}

/// Matches a command line against a configured blocked-command rule using
/// tokenization instead of raw substring matching. This prevents whitespace
/// and path-prefix bypasses while avoiding false blocks for non-root targets
/// (e.g. `rm -rf /tmp/build` prompts instead of being hard-blocked).
pub(super) fn command_matches_blocked(cmd: &str, blocked: &str) -> bool {
    let blocked = blocked.trim();
    if blocked.is_empty() {
        return false;
    }

    let mut budget = MAX_COMMAND_ANALYSIS_NODES;
    if match_blocked_command(cmd, blocked, 0, &mut budget) {
        return true;
    }
    for clean in [false, true]
        .into_iter()
        .filter_map(|join| deobfuscate_command(cmd, join))
    {
        if match_blocked_command(&clean, blocked, 0, &mut budget) {
            return true;
        }
    }
    false
}

pub(super) fn match_blocked_command(
    cmd: &str,
    blocked: &str,
    depth: usize,
    budget: &mut usize,
) -> bool {
    if depth >= MAX_COMMAND_ANALYSIS_DEPTH || *budget == 0 || cmd.len() > MAX_COMMAND_ANALYSIS_BYTES
    {
        return true;
    }
    *budget -= 1;

    // Shell constructs (e.g. fork bombs) cannot be matched reliably token by
    // token, so compare them after removing all whitespace.
    if blocked.chars().any(|c| SHELL_SEPARATORS.contains(&c)) {
        return normalize_whitespace_lower(cmd).contains(&normalize_whitespace_lower(blocked));
    }

    let segments = tokenize_command_segments(cmd);
    let blocked_segments = tokenize_command_segments(blocked);
    let Some(blocked_tokens) = blocked_segments.first() else {
        return false;
    };

    // Quoted or script payloads (e.g. `python -c "rm -rf /"`, `subprocess.run(['rm','-rf','/'])`)
    // are tokenized recursively so a destructive command hidden inside a string is still detected.
    // The input must shrink and remain within the analysis budget.
    if segments.iter().flatten().any(|token| {
        if is_nested_command_candidate(token, cmd) {
            if match_blocked_command(token, blocked, depth + 1, budget) {
                return true;
            }
            for clean in [false, true]
                .into_iter()
                .filter_map(|join| deobfuscate_command(token, join))
            {
                if match_blocked_command(&clean, blocked, depth + 1, budget) {
                    return true;
                }
            }
        }
        if token.contains([',', '[', ']', '{', '}']) && token.len() < cmd.len() {
            let spaced = token.replace([',', '[', ']', '{', '}'], " ");
            if spaced.len() <= MAX_COMMAND_ANALYSIS_BYTES
                && match_blocked_command(&spaced, blocked, depth + 1, budget)
            {
                return true;
            }
        }
        false
    }) {
        return true;
    }

    // A single-token rule such as `mkfs` matches the program anywhere in the
    // pipeline (including wrappers and compound groups) and versioned names (mkfs.ext4).
    if blocked_tokens.len() == 1 {
        let target = normalize_program_token(&blocked_tokens[0]);
        return segments.iter().flatten().any(|token| {
            let normalized = normalize_program_token(token);
            normalized == target || normalized.starts_with(&format!("{target}."))
        });
    }

    let blocked_program = normalize_program_token(&blocked_tokens[0]);
    let blocked_rest = expand_short_flags(&blocked_program, &blocked_tokens[1..]);
    let (blocked_flags, blocked_args) = split_flags_and_args(&blocked_program, &blocked_rest);

    for segment in segments {
        let mut occurrences = 0;
        for (start, token) in segment.iter().enumerate() {
            if normalize_program_token(token) != blocked_program {
                continue;
            }
            // Each one is compared with all that follows. No real command names its program this
            // often, and thousands of them would keep moat busy for minutes.
            occurrences += 1;
            if occurrences > 32 {
                return true;
            }

            if blocked_program == "git"
                && blocked_args.first().map(String::as_str) == Some("clean")
                && !blocked_flags.iter().any(|f| f == "-n" || f == "--dry-run")
                && is_git_clean_dry_run(&segment[start + 1..])
            {
                continue;
            }

            let rest = expand_short_flags(&blocked_program, &segment[start + 1..]);
            let (cmd_flags, cmd_args) = split_flags_and_args(&blocked_program, &rest);

            if blocked_flags.iter().all(|flag| cmd_flags.contains(flag))
                && contains_contiguous(&cmd_args, &blocked_args)
            {
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
mod builtin_regex_tests {
    use super::*;

    #[test]
    fn builtin_pwsh_regex_compiles_and_matches_encoded_command() {
        let re = builtin_pwsh_regex().expect("built-in pattern must compile");
        assert!(re.is_match("powershell.exe -NoProfile -enc AAAA"));
        assert!(re.is_match("pwsh /encodedcommand AAAA"));
        assert!(!re.is_match("powershell.exe -File script.ps1"));
    }

    #[test]
    fn policy_engine_with_default_config_builds() {
        assert!(PolicyEngine::new(PolicyConfig::default()).is_ok());
    }
}

#[cfg(test)]
mod command_matcher_tests {
    use super::*;

    #[test]
    fn matches_destructive_rm_root_across_whitespace_and_path_prefixes() {
        assert!(command_matches_blocked("rm -rf /", "rm -rf /"));
        assert!(command_matches_blocked("rm  -rf   /", "rm -rf /"));
        assert!(command_matches_blocked("/bin/rm -rf /", "rm -rf /"));
        assert!(command_matches_blocked("/usr/bin/rm -rf /", "rm -rf /"));
        assert!(command_matches_blocked("sudo rm -rf /", "rm -rf /"));
        assert!(command_matches_blocked("rm -fr /", "rm -rf /"));
        assert!(command_matches_blocked("rm -r -f /", "rm -rf /"));
        assert!(command_matches_blocked(
            "rm --recursive --force /",
            "rm -rf /"
        ));
        assert!(command_matches_blocked("rm -rf /*", "rm -rf /"));
        assert!(command_matches_blocked("rm -rf //", "rm -rf /"));
    }

    #[test]
    fn does_not_block_non_root_rm_targets() {
        assert!(!command_matches_blocked("rm -rf /tmp/build", "rm -rf /"));
        assert!(!command_matches_blocked("rm -rf ./target", "rm -rf /"));
        assert!(!command_matches_blocked(
            "rm -rf /tmp && echo /",
            "rm -rf /"
        ));
        assert!(!command_matches_blocked("echo rm -rf /tmp", "rm -rf /"));
    }

    #[test]
    fn matches_single_token_rules_with_extensions_and_wrappers() {
        assert!(command_matches_blocked("mkfs", "mkfs"));
        assert!(command_matches_blocked("mkfs.ext4 /dev/sda", "mkfs"));
        assert!(command_matches_blocked("sudo mkfs.xfs /dev/sda", "mkfs"));
        assert!(!command_matches_blocked("mkfsnot /dev/sda", "mkfs"));
    }

    #[test]
    fn matches_dd_and_format_variants() {
        assert!(command_matches_blocked(
            "dd if=/dev/zero of=/dev/sda",
            "dd if=/dev/zero"
        ));
        assert!(command_matches_blocked(
            "/bin/dd bs=1M if=/dev/zero",
            "dd if=/dev/zero"
        ));
        assert!(!command_matches_blocked(
            "dd if=/dev/urandom of=/dev/sda",
            "dd if=/dev/zero"
        ));
        assert!(command_matches_blocked("format c:", "format c:"));
        assert!(command_matches_blocked("format.com C:", "format c:"));
        assert!(!command_matches_blocked("format d:", "format c:"));
    }

    #[test]
    fn matches_powershell_encoded_flags_with_wrappers() {
        assert!(command_matches_blocked(
            "powershell -enc AAAA",
            "powershell -enc"
        ));
        assert!(command_matches_blocked(
            "powershell.exe -NoProfile -enc AAAA",
            "powershell -enc"
        ));
        assert!(command_matches_blocked("pwsh /e AAAA", "pwsh /e"));
        assert!(!command_matches_blocked(
            "powershell -File script.ps1",
            "powershell -enc"
        ));
    }

    #[test]
    fn matches_fork_bomb_across_whitespace() {
        assert!(command_matches_blocked(":(){ :|:& };:", ":(){ :|:& };:"));
        assert!(command_matches_blocked(":(){ :|:&};:", ":(){ :|:& };:"));
        assert!(!command_matches_blocked("echo fork bomb", ":(){ :|:& };:"));
    }

    #[test]
    fn unquoted_newlines_separate_command_segments() {
        let command = "printf first\nprintf second\r\nprintf third";
        assert_eq!(
            tokenize_command_segments(command),
            [
                ["printf", "first"],
                ["printf", "second"],
                ["printf", "third"],
            ]
        );
        assert!(!command_matches_regex(
            command,
            &regex::Regex::new(r"^printf fourth$").unwrap()
        ));
    }

    #[test]
    fn quoted_separators_stay_inside_arguments() {
        assert_eq!(
            tokenize_command_segments("printf 'left;right' && printf \"up|down\""),
            [["printf", "left;right"], ["printf", "up|down"]],
        );
    }

    #[test]
    fn literal_command_analysis_fails_closed_at_its_limit() {
        let rule = "printf restricted";
        assert!(!command_matches_blocked(r#"sh -c "printf ordinary""#, rule));

        // The tokenizer consumes one backslash before the space on each recursive pass.
        let escapes = "\\".repeat(MAX_COMMAND_ANALYSIS_DEPTH);
        let command = format!("printf ordinary{escapes} text");
        assert!(command_matches_blocked(&command, rule));
    }

    #[test]
    fn windows_paths_are_not_treated_as_escape_sequences() {
        assert!(command_matches_blocked(
            r"C:\Windows\System32\format.com C:",
            "format c:"
        ));
        assert!(command_matches_blocked(r"C:\bin\rm.exe -rf /", "rm -rf /"));
    }

    #[test]
    fn rejects_unknown_top_level_and_preset_toml_keys() {
        let typo: std::result::Result<PolicyConfig, _> = toml::from_str("compact_schema = true\n");
        let err = typo.unwrap_err().to_string();
        assert!(err.contains("compact_schema"), "got: {err}");

        let bad_preset: std::result::Result<PolicyConfig, _> =
            toml::from_str("[presets.custom]\nreadOnly = true\n");
        let err2 = bad_preset.unwrap_err().to_string();
        assert!(err2.contains("readOnly"), "got: {err2}");

        let ok: PolicyConfig = toml::from_str("compact_schemas = true\n").unwrap();
        assert!(ok.compact_schemas);
    }
}

//! Command arguments: extraction, shell tokenizing and blocked-command matching.
use super::*;

pub(super) const BUILTIN_PWSH_PATTERN: &str = r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*?(?:^|\s)[-/](?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\b";

/// Compiles the built-in PowerShell encoded-command pattern.
/// A compile failure is returned as an error so the policy engine refuses to start (fail-closed).
pub(super) fn builtin_pwsh_regex() -> Result<regex::Regex> {
    regex::Regex::new(BUILTIN_PWSH_PATTERN).map_err(|e| {
        MoatError::PolicyViolation(format!("Invalid built-in PowerShell regex: {}", e))
    })
}

pub(super) fn extract_command_from_value(
    val: &serde_json::Value,
    custom_keys: &[String],
) -> Option<String> {
    match val {
        serde_json::Value::Object(map) => {
            let cmd_keys = ["command", "cmd", "commandline", "exec", "program", "line"];
            let arg_keys = ["args", "arguments", "parameters", "params"];
            let script_keys = ["script", "code", "input", "expression"];

            let is_arg_key = |k_norm: &str| arg_keys.contains(&k_norm);
            let is_script_key = |k_norm: &str| script_keys.contains(&k_norm);
            let is_cmd_key = |k_norm: &str| {
                !is_arg_key(k_norm)
                    && !is_script_key(k_norm)
                    && (cmd_keys.contains(&k_norm)
                        || custom_keys
                            .iter()
                            .any(|ck| ck.to_lowercase().replace(['_', '-'], "") == k_norm))
            };

            let mut cmd_parts = Vec::new();
            let mut script_parts = Vec::new();
            let mut arg_parts = Vec::new();

            for (k, v) in map {
                let k_norm = k.to_lowercase().replace(['_', '-'], "");
                if is_cmd_key(&k_norm) {
                    cmd_parts.extend(extract_strings_from_value(v));
                } else if is_script_key(&k_norm) {
                    script_parts.extend(extract_strings_from_value(v));
                } else if is_arg_key(&k_norm) {
                    arg_parts.extend(extract_strings_from_value(v));
                }
            }

            if arg_parts.is_empty() {
                for v in map.values() {
                    if v.is_object() || v.is_array() {
                        if let Some(nested_args) = find_args_in_value(v) {
                            arg_parts.push(nested_args);
                            break;
                        }
                    }
                }
            }

            let mut combined_parts = Vec::new();
            if !cmd_parts.is_empty() {
                combined_parts.push(cmd_parts.join(" "));
            }
            if !script_parts.is_empty() {
                combined_parts.push(script_parts.join(" "));
            }
            if !arg_parts.is_empty() {
                combined_parts.push(arg_parts.join(" "));
            }

            if !combined_parts.is_empty() {
                return Some(combined_parts.join(" "));
            }

            for v in map.values() {
                if v.is_object() || v.is_array() {
                    if let Some(cmd) = extract_command_from_value(v, custom_keys) {
                        return Some(cmd);
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(cmd) = extract_command_from_value(item, custom_keys) {
                    return Some(cmd);
                }
            }
        }
        _ => {}
    }

    None
}

pub fn extract_command_argument(call: &ToolCallParams, custom_keys: &[String]) -> Option<String> {
    if let Some(args) = &call.arguments {
        extract_command_from_value(args, custom_keys)
    } else {
        None
    }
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
    "awk", "cat", "chgrp", "chmod", "chown", "chroot", "cp", "cut", "df", "du", "find", "grep",
    "head", "kill", "ln", "ls", "mkdir", "mount", "mv", "ps", "rm", "rmdir", "sed", "sort", "tail",
    "tar", "touch", "tr", "umount", "uniq", "wc", "xargs",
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
            None if ch == '\'' || ch == '"' => quote = Some(ch),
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
/// `/*`) all refer to the filesystem root and are treated as equivalent.
pub(super) fn normalize_arg_token(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    if !lower.is_empty() && lower.chars().all(|c| c == '/' || c == '\\') {
        return "/".to_string();
    }
    if lower == "/*" || lower == "\\*" {
        return "/".to_string();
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
pub(super) const MAX_COMMAND_ANALYSIS_NODES: usize = 256;
pub(super) const MAX_COMMAND_ANALYSIS_BYTES: usize = 64 * 1024;

pub(super) fn is_nested_command_candidate(word: &str, command: &str) -> bool {
    word.len() < command.len()
        && word
            .chars()
            .any(|ch| ch.is_whitespace() || SHELL_SEPARATORS.contains(&ch))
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
    let wrapper_mentions = cmd
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-')
        .filter(|word| wrapper_names.contains(&word.to_ascii_lowercase().as_str()))
        .count();
    if wrapper_mentions >= MAX_COMMAND_ANALYSIS_DEPTH {
        return true;
    }

    fn analyze(cmd: &str, re: &regex::Regex, depth: usize, budget: &mut usize) -> bool {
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

        let segments = tokenize_command_segments(cmd);
        for segment in &segments {
            for start in 0..segment.len() {
                if *budget == 0 {
                    return true;
                }
                *budget -= 1;
                let candidate = segment[start..].join(" ");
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
            if analyze(token, re, depth + 1, budget) {
                return true;
            }
        }
        false
    }

    let mut budget = MAX_COMMAND_ANALYSIS_NODES;
    analyze(cmd, re, 0, &mut budget)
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
    match_blocked_command(cmd, blocked, 0, &mut budget)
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

    // Quoted or script payloads (e.g. `python -c "rm -rf /"`) are tokenized
    // recursively so a destructive command hidden inside a string is still
    // detected. The input must shrink and remain within the analysis budget.
    if segments.iter().flatten().any(|token| {
        is_nested_command_candidate(token, cmd)
            && match_blocked_command(token, blocked, depth + 1, budget)
    }) {
        return true;
    }

    // A single-token rule such as `mkfs` matches the program anywhere in the
    // pipeline (including wrappers like sudo) and versioned names (mkfs.ext4).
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
        for (start, token) in segment.iter().enumerate() {
            if normalize_program_token(token) != blocked_program {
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

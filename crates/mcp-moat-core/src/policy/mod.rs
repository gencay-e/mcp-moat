use crate::audit::AuditLevel;
use crate::error::{MoatError, Result};
pub use crate::protocol::parse_file_uri_to_path;
use crate::protocol::ToolCallParams;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

mod arguments;
mod commands;
mod config;
mod git;
mod paths;
mod presets;
mod tools;

pub use arguments::*;
pub use commands::*;
pub use config::*;
use git::{is_git_tool, is_repository_argument};
pub use paths::*;
pub use tools::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block(String),
    AskOperator {
        tool_name: String,
        target_path: Option<PathBuf>,
        action_summary: String,
    },
}

/// A decision with the rule that made it and what was checked on the way (`moat explain`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    pub decision: Decision,
    /// Stable rule id: `hidden_tool`, `invalid_arguments`, `path_jail`, `file_tool_without_path`,
    /// `read_only`, `unknown_tool`, `blocked_command`, `command_needs_approval`, `protected_file`,
    /// `write_needs_approval`, `resource_uri` or `allowed`.
    pub rule: &'static str,
    pub checked_paths: Vec<CheckedPath>,
    pub command: Option<String>,
}

/// One path argument (or resource URI) and the result of the jail check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedPath {
    pub raw: String,
    pub resolved: Option<PathBuf>,
    pub error: Option<String>,
}

pub struct PolicyEngine {
    config: PolicyConfig,
    canonical_allowed_roots: Vec<PathBuf>,
    compiled_blocked_regexes: Vec<regex::Regex>,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Result<Self> {
        let mut canonical_allowed_roots = Vec::new();
        for path in &config.allowed_paths {
            let canonical = match path.canonicalize() {
                Ok(p) => p,
                Err(_) => std::env::current_dir()
                    .map(|cwd| cwd.join(path))
                    .unwrap_or_else(|_| path.clone()),
            };
            canonical_allowed_roots.push(canonical);
        }

        let mut compiled_blocked_regexes = Vec::new();
        // Built-in protection against PowerShell / pwsh encoded command variations (-e, -enc, /e, -encodedcommand)
        // Defends against flags inserted before encoded command (e.g. `powershell.exe -NoProfile -ExecutionPolicy Bypass -enc <payload>`)
        let pwsh_regex = builtin_pwsh_regex()?;
        compiled_blocked_regexes.push(pwsh_regex);

        for pattern in &config.blocked_commands_regex {
            let re = regex::Regex::new(pattern).map_err(|e| {
                MoatError::PolicyViolation(format!(
                    "Invalid regex pattern in blocked_commands_regex '{}': {}",
                    pattern, e
                ))
            })?;
            compiled_blocked_regexes.push(re);
        }

        for name in &config.blocked_files {
            if name.trim_matches(['*', ' ', '.']).is_empty() || name.contains(['/', '\\', '?']) {
                return Err(MoatError::PolicyViolation(format!(
                    "Invalid entry in blocked_files '{name}': give the name of a file or folder, not a path; only '*' is a wildcard"
                )));
            }
        }

        Ok(Self {
            config,
            canonical_allowed_roots,
            compiled_blocked_regexes,
        })
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn is_modifying_tool(&self, tool_name: &str) -> bool {
        is_modifying_tool(tool_name, &self.config.custom_modifying_tools)
    }

    pub fn is_tool_hidden(&self, tool_name: &str) -> bool {
        self.config
            .hidden_tools
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tool_name))
    }

    pub(super) fn is_non_file_tool(&self, tool_name: &str) -> bool {
        is_builtin_pathless_tool(tool_name)
            || self
                .config
                .non_file_tools
                .iter()
                .any(|t| t.eq_ignore_ascii_case(tool_name))
    }

    /// True if the tool is listed in `always_allow_tools` or `custom_always_allow_tools`
    /// (presets fill these lists).
    pub(super) fn is_listed_allowed(&self, tool_name: &str) -> bool {
        self.config
            .always_allow_tools
            .iter()
            .any(|t| t == tool_name)
            || self
                .config
                .custom_always_allow_tools
                .iter()
                .any(|t| t == tool_name)
    }

    pub fn extract_all_path_arguments(&self, call: &ToolCallParams) -> Vec<String> {
        // Global ignore keys (operator decision in moat.toml) plus the keys of a preset, which
        // apply only to the tools of that preset.
        let mut ignore = self.config.ignore_path_keys.clone();
        if let Some(keys) = self.config.tool_ignore_path_keys.get(&call.name) {
            ignore.extend(keys.iter().cloned());
        }
        let mut paths =
            extract_all_path_arguments_ignoring(call, &self.config.custom_path_keys, &ignore);

        // moat knows the argument names of the standard and preset tools. Any other tool may take
        // a path under a name moat does not know (`document`, `image`), so there a value that
        // clearly is a path is checked too.
        if !is_standard_file_tool(&call.name)
            && !self.is_non_file_tool(&call.name)
            && !PolicyConfig::is_builtin_preset_tool(&call.name)
        {
            if let Some(args) = &call.arguments {
                ignore.extend(self.config.custom_command_keys.iter().cloned());
                extract_evident_paths(args, &mut paths, &ignore, false);
            }
        }
        paths
    }

    pub fn extract_command_argument(&self, call: &ToolCallParams) -> Option<String> {
        extract_command_argument(call, &self.config.custom_command_keys)
    }

    pub fn evaluate_resource_read(&self, uri: &str) -> Decision {
        self.explain_resource_read(uri).decision
    }

    pub fn explain_resource_read(&self, uri: &str) -> Explanation {
        let explanation = |decision, rule, resolved, error| Explanation {
            decision,
            rule,
            checked_paths: vec![CheckedPath {
                raw: uri.to_string(),
                resolved,
                error,
            }],
            command: None,
        };
        let path = match parse_file_uri_to_path(uri) {
            Ok(p) => p,
            Err(e) => {
                let reason = e.to_string();
                return explanation(
                    Decision::Block(reason.clone()),
                    "resource_uri",
                    None,
                    Some(reason),
                );
            }
        };
        match self.validate_path_secure(&path.to_string_lossy()) {
            Ok(resolved) => explanation(Decision::Allow, "allowed", Some(resolved), None),
            Err(e) => {
                let reason = e.to_string();
                explanation(
                    Decision::Block(reason.clone()),
                    "path_jail",
                    None,
                    Some(reason),
                )
            }
        }
    }

    /// `prompts/get`: a server can read files to build a prompt, so its path arguments have to be
    /// in the jail, and a folder must not use a git directory with another name than `.git`.
    pub fn evaluate_prompt_get(&self, prompt: &ToolCallParams) -> Decision {
        if prompt.arguments.as_ref().is_some_and(|a| !a.is_object()) {
            return Decision::Block("'arguments' of a prompt must be a JSON object".to_string());
        }
        for raw in self.extract_all_path_arguments(prompt) {
            match self.validate_path_secure(&raw) {
                Ok(path) if path.is_dir() => {
                    if let Some(reason) = self.git_directory_reason(&path, &raw) {
                        return Decision::Block(reason);
                    }
                }
                Ok(_) => {}
                Err(err) => return Decision::Block(err.to_string()),
            }
        }
        Decision::Allow
    }

    fn git_directory_reason(&self, path: &Path, raw: &str) -> Option<String> {
        let fake = self.find_unprotected_git_dir(path)?;
        Some(format!(
            "'{raw}' uses the git directory '{}', which is not named .git; its settings can run commands",
            fake.display()
        ))
    }

    /// Evaluates whether an incoming tool call is permitted, requires prompt, or is blocked.
    ///
    /// Order of checks (the first match wins; the table in docs/security-model.md is the
    /// reference):
    /// 1. hidden tool, non-object arguments: Block
    /// 2. every path-like argument is extracted and checked against the jail and the lexical
    ///    rules: any failure is Block, whatever the tool name or the other arguments are
    /// 3. a file tool without any verifiable path: Block
    /// 4. modifying tool in read-only mode: Block
    /// 5. a tool that is not authorized and does not modify: Block
    /// 6. blocked command: Block
    /// 7. any other command argument: AskOperator
    /// 8. modifying tool and (protected file, or `require_approval_on_write`, with or without a
    ///    path, or not authorized): AskOperator
    /// 9. otherwise Allow
    ///
    /// Authorized means: listed in `always_allow_tools` / `custom_always_allow_tools` (presets
    /// fill these lists) or an exact standard filesystem tool name. Classification as modifying
    /// (`custom_modifying_tools`, name patterns) never authorizes a call.
    pub fn evaluate_tool_call(&self, call: &ToolCallParams) -> Decision {
        self.explain_tool_call(call).decision
    }

    /// The decision of `evaluate_tool_call` with the rule that made it; the single
    /// implementation behind both.
    pub fn explain_tool_call(&self, call: &ToolCallParams) -> Explanation {
        let tool_name = call.name.as_str();
        let mut out = Explanation {
            decision: Decision::Allow,
            rule: "allowed",
            checked_paths: Vec::new(),
            command: None,
        };
        macro_rules! finish {
            ($rule:expr, $decision:expr) => {{
                out.decision = $decision;
                out.rule = $rule;
                return out;
            }};
        }

        // 1. Hidden tools and malformed arguments
        if self.is_tool_hidden(tool_name) {
            finish!(
                "hidden_tool",
                Decision::Block(format!(
                    "Tool '{}' is hidden and disabled by policy",
                    tool_name
                ))
            );
        }

        if let Some(args) = &call.arguments {
            if !args.is_object() {
                finish!(
                    "invalid_arguments",
                    Decision::Block(
                        "Invalid tool call: 'arguments' parameter must be a JSON object"
                            .to_string(),
                    )
                );
            }
        }

        // 2. Extract and validate ALL target paths (single paths, arrays, source/destination)
        // before anything else is decided. Fail-closed: if ANY path is invalid or out-of-jail,
        // block immediately. This prevents multi-path short-circuit bypasses (valid source +
        // out-of-jail destination) and prompts for calls that must never reach the operator.
        let extracted_paths = self.extract_all_path_arguments(call);
        let mut resolved_paths = Vec::new();
        for path_str in &extracted_paths {
            match self.validate_path_secure(path_str) {
                Ok(resolved_path) => {
                    out.checked_paths.push(CheckedPath {
                        raw: path_str.clone(),
                        resolved: Some(resolved_path.clone()),
                        error: None,
                    });
                    resolved_paths.push((resolved_path, path_str.as_str()))
                }
                Err(err) => {
                    out.checked_paths.push(CheckedPath {
                        raw: path_str.clone(),
                        resolved: None,
                        error: Some(err.to_string()),
                    });
                    finish!("path_jail", Decision::Block(err.to_string()));
                }
            }
        }

        // A git tool runs git with the settings of the repository it is given.
        let is_git = is_git_tool(tool_name);
        if is_git {
            // A repository moved there after this check would not have been checked.
            for (path, raw) in &resolved_paths {
                if !path.exists() && is_repository_argument(call, raw) {
                    finish!(
                        "git_directory",
                        Decision::Block(format!("The repository '{raw}' does not exist"))
                    );
                }
            }
            for (path, raw) in resolved_paths.iter().filter(|(path, _)| path.is_dir()) {
                if let Some(reason) = self.git_directory_reason(path, raw) {
                    finish!("git_directory", Decision::Block(reason));
                }
            }
        }

        // 3. Fail-closed: a file/path-based tool without a path that could be extracted (also
        // when it has no arguments at all) is never allowed or prompted automatically.
        if is_file_tool(tool_name)
            && !self.is_non_file_tool(tool_name)
            && extracted_paths.is_empty()
        {
            finish!(
                "file_tool_without_path",
                Decision::Block("Path argument could not be verified for file tool".to_string())
            );
        }

        // 4. Dangerous write actions in read-only mode
        // A browser snapshot can optionally write a file. Its path has already passed the jail.
        let snapshot_output =
            tool_name.eq_ignore_ascii_case("browser_snapshot") && !extracted_paths.is_empty();
        let is_write = self.is_modifying_tool(tool_name) || snapshot_output;
        if is_write && self.config.read_only {
            finish!(
                "read_only",
                Decision::Block(format!(
                    "Read-only policy active: modifying tool '{}' is prohibited",
                    tool_name
                ))
            );
        }

        // The agent read a masked or cut file and writes it back: that would replace the secret by
        // the placeholder, or drop the rest of the file.
        if is_write
            && call
                .arguments
                .as_ref()
                .is_some_and(|args| args.to_string().contains(crate::dlp::MARKER))
        {
            finish!(
                "masked_secret",
                Decision::Block(format!(
                    "The arguments contain '{}', which moat puts in place of a masked secret or of cut output. Writing it would destroy the real content. Change only the other lines, for example with edit_file",
                    crate::dlp::MARKER
                ))
            );
        }

        // 5. Authorization and classification, decided before anything can prompt. A path in the
        // jail is not enough: the tool must be listed as allowed (by the user or by a preset) or
        // be an exact standard filesystem tool name. A name that only matches a generic pattern,
        // or a tool that is only classified as modifying, is unknown. An unknown tool that does
        // not modify is blocked, so a `command` argument cannot turn it into a prompt.
        let authorized = self.is_listed_allowed(tool_name)
            || (is_standard_file_tool(tool_name) && (!extracted_paths.is_empty() || !is_write));
        if !authorized && !is_write {
            finish!(
                "unknown_tool",
                Decision::Block(format!(
                    "Unrecognized tool '{}' is not whitelisted by policy",
                    tool_name
                ))
            );
        }

        // 6. Command arguments: a blocked command is always a block.
        let command = self.extract_command_argument(call);
        out.command = command.clone();
        if let Some(cmd_str) = &command {
            for blocked in &self.config.blocked_commands {
                if command_matches_blocked(cmd_str, blocked) {
                    finish!(
                        "blocked_command",
                        Decision::Block(format!(
                            "Prohibited destructive command detected: matches '{}'",
                            blocked
                        ))
                    );
                }
            }

            for re in &self.compiled_blocked_regexes {
                if command_matches_regex(cmd_str, re) {
                    finish!(
                        "blocked_command",
                        Decision::Block(format!(
                            "Prohibited destructive command detected: matches pattern '{}'",
                            re.as_str()
                        ))
                    );
                }
            }
        }

        // 7./8. Operator approval. Any of these asks, none of them allows: a command argument, a
        // write to a protected file (only when a path exists), `require_approval_on_write` for
        // every modifying tool (with or without a path), and an unauthorized modifying tool.
        let target_path = resolved_paths.first().map(|(p, _)| p.clone());
        if let Some(cmd_str) = &command {
            let action_summary = if has_dangerous_shell_metacharacters(cmd_str) {
                format!(
                    "Command contains dangerous shell metacharacters: {}",
                    summarize_call(call)
                )
            } else {
                summarize_call(call)
            };
            finish!(
                "command_needs_approval",
                Decision::AskOperator {
                    tool_name: tool_name.to_string(),
                    target_path,
                    action_summary,
                }
            );
        }

        if is_write {
            for (resolved_path, raw_str) in &resolved_paths {
                // The folder a git tool works in is not what it modifies.
                let is_git_folder = is_git && resolved_path.is_dir();
                if self.is_protected_file(resolved_path)
                    || (!is_git_folder && self.contains_protected_target(resolved_path))
                    || (!is_git && self.is_git_directory_write(resolved_path, tool_name))
                {
                    finish!(
                        "protected_file",
                        Decision::AskOperator {
                            tool_name: tool_name.to_string(),
                            target_path: Some(resolved_path.clone()),
                            action_summary: format!(
                                "Attempted modification of protected configuration/hook: {}",
                                raw_str
                            ),
                        }
                    );
                }
            }

            if self.config.require_approval_on_write || !authorized || snapshot_output {
                finish!(
                    "write_needs_approval",
                    Decision::AskOperator {
                        tool_name: tool_name.to_string(),
                        target_path,
                        action_summary: summarize_call(call),
                    }
                );
            }
        }

        // 9. Authorized and nothing asked for approval.
        out
    }
}

fn summarize_call(call: &ToolCallParams) -> String {
    if let Some(args) = &call.arguments {
        format!(
            "{}({})",
            call.name,
            serde_json::to_string(args).unwrap_or_default()
        )
    } else {
        format!("{}()", call.name)
    }
}

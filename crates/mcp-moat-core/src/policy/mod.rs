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
    /// `write_needs_approval`, `git_directory`, `masked_secret`, `resource_uri` or `allowed`.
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
                Err(_) => absolute_normalized_path(path).unwrap_or_else(|| {
                    std::env::current_dir()
                        .map(|cwd| cwd.join(path))
                        .unwrap_or_else(|_| path.clone())
                }),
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
            if name.trim() != *name
                || name.trim_matches(['*', ' ', '.']).is_empty()
                || name.contains(['/', '\\', '?'])
            {
                return Err(MoatError::PolicyViolation(format!(
                    "Invalid entry in blocked_files '{name}': give the name of a file or folder, not a path; only '*' is a wildcard"
                )));
            }
        }

        // `--preset` ignores the case, so it could take either of the two.
        let mut names: Vec<String> = config.presets.keys().map(|n| n.to_lowercase()).collect();
        names.sort();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(MoatError::PolicyViolation(format!(
                "Two presets have the name '{}': upper and lower case make no difference",
                pair[0]
            )));
        }

        // Entries that never match would leave a gap without a message.
        for name in &config.protected_files {
            if name.to_string_lossy().contains('*') && !name.exists() {
                return Err(MoatError::PolicyViolation(format!(
                    "Invalid entry in protected_files '{}': '*' is no wildcard here; name each file, or use blocked_files",
                    name.display()
                )));
            }
        }
        for (list, names) in [
            ("custom_modifying_tools", &config.custom_modifying_tools),
            ("hidden_tools", &config.hidden_tools),
            ("always_allow_tools", &config.always_allow_tools),
            (
                "custom_always_allow_tools",
                &config.custom_always_allow_tools,
            ),
            ("non_file_tools", &config.non_file_tools),
            ("custom_path_keys", &config.custom_path_keys),
            ("ignore_path_keys", &config.ignore_path_keys),
            ("custom_command_keys", &config.custom_command_keys),
            ("allowed_methods", &config.allowed_methods),
            ("pass_env", &config.pass_env),
        ] {
            if let Some(name) = names
                .iter()
                .find(|n| n.is_empty() || n.trim() != *n || n.contains('*'))
            {
                return Err(MoatError::PolicyViolation(format!(
                    "Invalid entry in {list} '{name}': give the exact name, without blanks around it and without '*'"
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

    pub fn is_git_tool(tool_name: &str) -> bool {
        is_git_tool(tool_name)
    }

    pub fn is_modifying_tool(&self, tool_name: &str) -> bool {
        is_modifying_tool(tool_name, &self.config.custom_modifying_tools)
            // Only for tools that are allowed: an unknown one stays blocked instead of asking. Git
            // tools have modes.
            || (self.is_listed_allowed(tool_name)
                && !is_git_tool(tool_name)
                && writes_by_name(tool_name))
    }

    pub fn is_tool_hidden(&self, tool_name: &str) -> bool {
        self.config
            .hidden_tools
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tool_name))
    }

    pub fn is_non_file_tool(&self, tool_name: &str) -> bool {
        is_builtin_pathless_tool(tool_name)
            || self
                .config
                .non_file_tools
                .iter()
                .any(|t| t.eq_ignore_ascii_case(tool_name))
    }

    /// True if the tool is listed in `always_allow_tools` or `custom_always_allow_tools`
    /// (presets fill these lists).
    pub fn is_listed_allowed(&self, tool_name: &str) -> bool {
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

    /// True if this call mutates state (modifying tool name, browser output file, or non-read git mode).
    pub fn is_write_call(&self, call: &ToolCallParams) -> bool {
        let extracted = self.extract_all_path_arguments(call);
        let snapshot_output = Self::is_browser_output_tool(&call.name) && !extracted.is_empty();
        let git_mode = if is_git_tool(&call.name) {
            git::git_mode(call)
        } else {
            git::GitMode::Read
        };
        self.is_modifying_tool(&call.name) || snapshot_output || git_mode != git::GitMode::Read
    }

    /// True if this call is a git tool running a deleting/overwriting/unknown mode.
    pub fn is_git_change_call(&self, call: &ToolCallParams) -> bool {
        is_git_tool(&call.name) && git::git_mode(call) == git::GitMode::Change
    }

    pub fn extract_all_path_arguments(&self, call: &ToolCallParams) -> Vec<String> {
        let mut paths = self.extract_paths(call);
        if let Some(decoded) = with_decoded_json(call) {
            paths.extend(self.extract_paths(&decoded));
        }
        without_duplicates(paths)
    }

    fn extract_paths(&self, call: &ToolCallParams) -> Vec<String> {
        // Global ignore keys (operator decision in moat.toml) plus the keys of a preset, which
        // apply only to the tools of that preset.
        let mut ignore = self.config.ignore_path_keys.clone();
        if let Some(keys) = self.config.tool_ignore_path_keys.get(&call.name) {
            ignore.extend(keys.iter().cloned());
        }
        let mut paths =
            extract_all_path_arguments_ignoring(call, &self.config.custom_path_keys, &ignore);
        if !self.config.blocked_files.is_empty() {
            if let Some(args) = &call.arguments {
                self.extract_blocked_url_db_paths(args, &ignore, &mut paths);
            }
        }

        // moat knows the argument names of the standard and preset tools. Any other tool may take
        // a path under a name moat does not know (`document`, `image`), so there a value that
        // clearly is a path is checked too, also in `non_file_tools`: these need no path, but one that
        // is there counts. Other servers have tools with these four names as well.
        let is_git = is_git_tool(&call.name);
        let common_name = ["fetch", "grep", "http_get", "query"].contains(&call.name.as_str());
        if is_git
            || (!is_standard_file_tool(&call.name)
                && (!PolicyConfig::is_builtin_preset_tool(&call.name)
                    || (common_name && !self.is_non_file_tool(&call.name))))
        {
            if let Some(args) = &call.arguments {
                ignore.extend(self.config.custom_command_keys.iter().cloned());
                // For git tools, inspect every argument (including ignored ref keys like
                // base_branch/ref1/target and nested objects) for evident filesystem paths.
                let evident_ignore: Vec<String> = if is_git { Vec::new() } else { ignore };
                extract_evident_paths(args, &mut paths, &evident_ignore, false);
            }
        }
        // For git tools, values under ignored ref keys (`target`, `source`, ...) can still name
        // a local `./path` or a file listed in `blocked_files`. Check those explicitly without
        // blocking normal git refs like `HEAD~1`.
        if is_git {
            self.extract_git_ref_paths(call, &mut paths);
        }
        // sqlite/postgres accept `:memory:` as an in-memory database name.
        if matches!(
            call.name.as_str(),
            "read_query"
                | "write_query"
                | "execute_query"
                | "list_tables"
                | "describe_table"
                | "show_schema"
                | "create_table"
                | "drop_table"
                | "append_insight"
                | "query"
        ) {
            paths.retain(|p| p != ":memory:");
        }
        without_duplicates(paths)
    }

    fn extract_blocked_url_db_paths(
        &self,
        val: &serde_json::Value,
        ignore: &[String],
        paths: &mut Vec<String>,
    ) {
        match val {
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    let k_norm = norm_key(k);
                    if !ignore.iter().any(|ik| norm_key(ik) == k_norm) && is_url_key(&k_norm) {
                        let items: Vec<&str> = match v {
                            serde_json::Value::String(s) => vec![s.as_str()],
                            serde_json::Value::Array(arr) => {
                                arr.iter().filter_map(serde_json::Value::as_str).collect()
                            }
                            _ => Vec::new(),
                        };
                        for s in items {
                            for cand in extract_triple_slash_db_paths(s) {
                                if self.blocked_name(Path::new(&cand)).is_some() {
                                    paths.push(cand);
                                }
                            }
                        }
                    }
                    if v.is_object() || v.is_array() {
                        self.extract_blocked_url_db_paths(v, ignore, paths);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    self.extract_blocked_url_db_paths(item, ignore, paths);
                }
            }
            _ => {}
        }
    }

    fn extract_git_ref_paths(&self, call: &ToolCallParams, paths: &mut Vec<String>) {
        let Some(args) = call.arguments.as_ref().and_then(|args| args.as_object()) else {
            return;
        };
        let base = args
            .iter()
            .find(|(k, _)| BASE_DIR_KEYS.contains(&norm_key(k).as_str()))
            .or_else(|| args.iter().find(|(k, _)| norm_key(k) == "path"))
            .and_then(|(_, v)| v.as_str())
            .filter(|s| !is_http_url(s) && !is_remote_url(s))
            .map(str::to_string);
        self.visit_git_ref_paths(call.arguments.as_ref().unwrap(), &base, 0, paths);
    }

    fn visit_git_ref_paths(
        &self,
        val: &serde_json::Value,
        base: &Option<String>,
        depth: usize,
        paths: &mut Vec<String>,
    ) {
        const GIT_REF_KEYS: [&str; 15] = [
            "target",
            "source",
            "from",
            "to",
            "revision",
            "commit",
            "object",
            "ref",
            "rev",
            "ref1",
            "ref2",
            "treeish",
            "basebranch",
            "startpoint",
            "branchname",
        ];
        if depth > 128 {
            return;
        }
        match val {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if GIT_REF_KEYS.contains(&norm_key(key).as_str()) {
                        let values: Vec<&str> = match value {
                            serde_json::Value::String(s) => vec![s.as_str()],
                            serde_json::Value::Array(arr) => {
                                arr.iter().filter_map(serde_json::Value::as_str).collect()
                            }
                            _ => Vec::new(),
                        };
                        for raw in values {
                            let text = raw.trim();
                            // `HEAD:.env` names a file in a commit; `:(attr:text).env` and
                            // `HEAD::(attr:text).env` use pathspec magic. A plain `x.pem` can be a
                            // branch, so it counts only if there is such a file.
                            let in_commit = text
                                .split_once(":(")
                                .filter(|(prefix, _)| prefix.is_empty() || prefix.ends_with(':'))
                                .and_then(|(_, after_magic)| {
                                    after_magic.find(')').map(|end| {
                                        after_magic[end + 1..].trim_start_matches(['!', '^', '/'])
                                    })
                                })
                                .or_else(|| {
                                    text.rsplit_once(':').map(|(_, file)| {
                                        file.split_once(')')
                                            .filter(|_| file.starts_with('('))
                                            .map_or(file, |(_, file)| file)
                                            .trim_start_matches(['!', '^', '/'])
                                    })
                                });
                            let candidate = resolve_against_base(base, in_commit.unwrap_or(text));
                            let is_blocked = self
                                .blocked_name(Path::new(in_commit.unwrap_or(text)))
                                .is_some_and(|name| {
                                    in_commit.is_some()
                                        // No branch has a part that begins with a dot.
                                        || name.starts_with('.')
                                        || Path::new(&candidate).symlink_metadata().is_ok()
                                });
                            if text.starts_with("./") || text.starts_with(".\\") || is_blocked {
                                paths.push(candidate);
                            }
                        }
                    }
                    if value.is_object() || value.is_array() {
                        self.visit_git_ref_paths(value, base, depth + 1, paths);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    if item.is_object() || item.is_array() {
                        self.visit_git_ref_paths(item, base, depth + 1, paths);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn extract_command_argument(&self, call: &ToolCallParams) -> Option<String> {
        let commands = self.commands(call);
        (!commands.is_empty()).then(|| commands.join("\n"))
    }

    /// Every command of the call, also in arguments that are JSON text.
    fn commands(&self, call: &ToolCallParams) -> Vec<String> {
        let custom_keys = &self.config.custom_command_keys;
        let mut commands = all_commands(call, custom_keys);
        if let Some(decoded) = with_decoded_json(call) {
            let decoded = all_commands(&decoded, custom_keys);
            if decoded != commands {
                commands.extend(decoded);
            }
        }
        commands
    }

    /// Playwright read tools that write their result to a file if they get a `filename`.
    pub fn is_browser_output_tool(tool_name: &str) -> bool {
        [
            "browser_snapshot",
            "browser_find",
            "browser_console_messages",
            "browser_network_requests",
            "browser_network_request",
        ]
        .iter()
        .any(|name| tool_name.eq_ignore_ascii_case(name))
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
                let is_file = uri.trim().to_ascii_lowercase().starts_with("file:");
                let hint = if is_file {
                    ""
                } else {
                    ". moat serves only file:// resources"
                };
                let reason = format!("{e}{hint}");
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
    /// Some servers run a command for a prompt. There is no approval for prompts, so a command
    /// argument is blocked. `code` or `line` in a prompt are ordinary text.
    pub fn evaluate_prompt_get(&self, prompt: &ToolCallParams) -> Decision {
        if prompt.arguments.as_ref().is_some_and(|a| !a.is_object()) {
            return Decision::Block("'arguments' of a prompt must be a JSON object".to_string());
        }
        if let Err(reason) = decode_json_strings(prompt.arguments.as_ref()) {
            return Decision::Block(reason);
        }
        // Also in JSON text and in nested arguments.
        let decoded = with_decoded_json(prompt);
        if [Some(prompt), decoded.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|prompt| prompt.arguments.as_ref())
            .any(|args| has_command_key(args, &self.config.custom_command_keys))
        {
            return Decision::Block(
                "The prompt has a command argument; a server could run it without approval"
                    .to_string(),
            );
        }
        let is_git = is_git_tool(&prompt.name);
        let mut paths = Vec::new();
        let mut ignore = self.config.ignore_path_keys.clone();
        if is_git {
            for k in [
                "target",
                "source",
                "from",
                "to",
                "revision",
                "commit",
                "branch_name",
                "base_branch",
                "start_point",
                "message",
            ] {
                ignore.push(k.to_string());
            }
        }
        paths.extend(extract_all_path_arguments_ignoring(
            prompt,
            &self.config.custom_path_keys,
            &ignore,
        ));
        if !self.config.blocked_files.is_empty() {
            if let Some(args) = &prompt.arguments {
                self.extract_blocked_url_db_paths(args, &ignore, &mut paths);
            }
        }
        if let Some(args) = &prompt.arguments {
            let evident_ignore = if is_git { Vec::new() } else { ignore.clone() };
            extract_evident_paths_all_keys(args, &mut paths, &evident_ignore, false);
        }
        if let Some(decoded) = decoded {
            for p in extract_all_path_arguments_ignoring(
                &decoded,
                &self.config.custom_path_keys,
                &ignore,
            ) {
                paths.push(p);
            }
            if !self.config.blocked_files.is_empty() {
                if let Some(args) = &decoded.arguments {
                    self.extract_blocked_url_db_paths(args, &ignore, &mut paths);
                }
            }
            if let Some(args) = &decoded.arguments {
                let evident_ignore = if is_git { Vec::new() } else { ignore };
                extract_evident_paths_all_keys(args, &mut paths, &evident_ignore, false);
            }
            if is_git {
                self.extract_git_ref_paths(&decoded, &mut paths);
            }
        }
        if is_git {
            self.extract_git_ref_paths(prompt, &mut paths);
        }
        let paths = without_duplicates(paths);
        if paths.len() > MAX_PATHS_PER_CALL {
            return Decision::Block(too_many_paths(paths.len()));
        }
        let mut resolved = Vec::new();
        for raw in &paths {
            if is_git && git::has_variable(raw) {
                return Decision::Block(format!("The repository '{raw}' contains a variable"));
            }
            match self.validate_path_secure(raw) {
                Ok(path) => {
                    if is_git && !path.exists() && is_repository_argument(prompt, raw) {
                        return Decision::Block(format!("The repository '{raw}' does not exist"));
                    }
                    resolved.push((path, raw.as_str()));
                }
                Err(err) => return Decision::Block(err.to_string()),
            }
        }
        if is_git {
            if let Some(reason) = self.git_folders_reason(prompt, &resolved) {
                return Decision::Block(reason);
            }
        }
        Decision::Allow
    }

    /// Why git must not run in the folders of this call. Without a repository argument, git runs in
    /// the folder in which moat was started, so that one has to be allowed too.
    fn git_folders_reason(
        &self,
        call: &ToolCallParams,
        resolved: &[(PathBuf, &str)],
    ) -> Option<String> {
        let mut folders: Vec<(&Path, &str)> = Vec::new();
        for (path, raw) in resolved {
            if path.is_dir() {
                folders.push((path.as_path(), *raw));
            } else if let Some(parent) = path.parent().filter(|parent| parent.is_dir()) {
                folders.push((parent, *raw));
            }
        }
        let has_repository_folder = resolved
            .iter()
            .any(|(path, raw)| path.is_dir() && is_repository_argument(call, raw));
        let current = std::env::current_dir().and_then(|folder| folder.canonicalize());
        if !has_repository_folder {
            match &current {
                Ok(folder) if self.is_within_allowed_roots(folder) => {
                    folders.push((folder.as_path(), "."));
                }
                _ if git::is_repo_creation_tool(&call.name) && !resolved.is_empty() => {}
                _ => return Some(
                    "The git call has no repository path inside the allowed folders and the current working directory is outside the allowed folders".to_string(),
                ),
            }
        }
        folders
            .into_iter()
            .find_map(|(path, raw)| self.git_directory_reason(&call.name, path, raw))
    }

    fn git_directory_reason(&self, tool_name: &str, path: &Path, raw: &str) -> Option<String> {
        if let Some(escaped) = self.find_escaped_dot_git(path) {
            return Some(format!(
                "'{raw}' uses a .git link or pointer targeting '{}', which is outside the allowed folders or cannot be verified; allow the folder of the main repository too",
                escaped.display()
            ));
        }
        if let Some(fake) = self.find_unprotected_git_dir(path) {
            return Some(format!(
                "'{raw}' uses the git directory '{}', which is not named .git; its settings can run commands",
                fake.display()
            ));
        }
        // These make a repository of their own.
        if git::is_repo_creation_tool(tool_name) {
            return None;
        }
        let name = tool_name.to_ascii_lowercase().replace(['-', '_'], "");
        let Some(outer) = self.find_outer_repository(path) else {
            // Without a repository, `git diff` compares any two files, also outside.
            return (name.contains("diff") && !self.has_repository(path)).then(|| {
                format!("'{raw}' is not in a git repository, so git would compare plain files")
            });
        };
        Some(format!(
            "'{raw}' belongs to the repository '{}', which is outside the allowed folders; allow that folder to use git tools",
            outer.display()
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

        if let Err(reason) = decode_json_strings(call.arguments.as_ref()) {
            finish!("invalid_arguments", Decision::Block(reason));
        }

        // 2. Extract and validate ALL target paths (single paths, arrays, source/destination)
        // before anything else is decided. Fail-closed: if ANY path is invalid or out-of-jail,
        // block immediately. This prevents multi-path short-circuit bypasses (valid source +
        // out-of-jail destination) and prompts for calls that must never reach the operator.
        let extracted_paths = self.extract_all_path_arguments(call);
        if extracted_paths.len() > MAX_PATHS_PER_CALL {
            finish!(
                "path_jail",
                Decision::Block(too_many_paths(extracted_paths.len()))
            );
        }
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
                // Some versions of mcp-server-git replace variables in this argument.
                if git::has_variable(raw)
                    && (is_repository_argument(call, raw) || git::is_repo_creation_tool(tool_name))
                {
                    finish!(
                        "git_directory",
                        Decision::Block(format!("The repository '{raw}' contains a variable"))
                    );
                }
                if !path.exists() && is_repository_argument(call, raw) {
                    finish!(
                        "git_directory",
                        Decision::Block(format!("The repository '{raw}' does not exist"))
                    );
                }
            }
            if let Some(reason) = self.git_folders_reason(call, &resolved_paths) {
                finish!("git_directory", Decision::Block(reason));
            }
        }

        // Moving, copying or deleting a folder must not move/copy/delete entries in blocked_files.
        // Not for a tool that only works in a folder: `cargo test` in a project with a `.env`.
        if !self.config.blocked_files.is_empty()
            && !is_git
            && self.is_modifying_tool(tool_name)
            && takes_whole_folder(tool_name)
        {
            for (path, _) in &resolved_paths {
                if path.is_dir() && !is_dir_creation_tool(tool_name) {
                    if let Some(name) = self.directory_contains_blocked(path) {
                        finish!(
                            "path_jail",
                            Decision::Block(format!(
                                "'{name}' is listed in blocked_files and must not be read or changed"
                            ))
                        );
                    }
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
        // A browser read tool can optionally write a file. Its path has already passed the jail.
        let snapshot_output =
            Self::is_browser_output_tool(tool_name) && !extracted_paths.is_empty();
        let git_mode = if is_git {
            git::git_mode(call)
        } else {
            git::GitMode::Read
        };
        let is_write =
            self.is_modifying_tool(tool_name) || snapshot_output || git_mode != git::GitMode::Read;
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
        let commands = self.commands(call);
        let command = (!commands.is_empty()).then(|| commands.join("\n"));
        out.command = command.clone();
        // One by one: a quote in one command must not hide the next one.
        for cmd_str in &commands {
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

        // moat cannot tell whether a listed tool with another name writes (`insert_contents`), so it
        // asks for protected files.
        if !is_write && !is_git && !reads_by_name(tool_name) {
            for (resolved_path, raw_str) in &resolved_paths {
                if self.is_protected_file(resolved_path)
                    || is_protected_system_file(Path::new(raw_str))
                    || self.contains_protected_target(resolved_path)
                    || self.is_git_directory_write(resolved_path, tool_name)
                {
                    finish!(
                        "protected_file",
                        Decision::AskOperator {
                            tool_name: tool_name.to_string(),
                            target_path: Some(resolved_path.clone()),
                            action_summary: format!(
                                "Possible modification of protected configuration/hook: {}. Call: {}",
                                raw_str,
                                summarize_call(call)
                            ),
                        }
                    );
                }
            }
        }

        if is_write {
            for (resolved_path, raw_str) in &resolved_paths {
                // The folder a git tool works in is not what it modifies.
                let is_git_folder = is_git && resolved_path.is_dir();
                let creating_dir = is_dir_creation_tool(tool_name);
                // The name as written counts too: `.env` can be a link to a file with another name.
                if self.is_protected_file(resolved_path)
                    || is_protected_system_file(Path::new(raw_str))
                    || (!is_git_folder
                        && !creating_dir
                        && self.contains_protected_target(resolved_path))
                    || (!is_git && self.is_git_directory_write(resolved_path, tool_name))
                {
                    finish!(
                        "protected_file",
                        Decision::AskOperator {
                            tool_name: tool_name.to_string(),
                            target_path: Some(resolved_path.clone()),
                            action_summary: format!(
                                "Attempted modification of protected configuration/hook: {}. Call: {}",
                                raw_str,
                                summarize_call(call)
                            ),
                        }
                    );
                }
            }

            if self.config.require_approval_on_write
                || !authorized
                || snapshot_output
                || git_mode == git::GitMode::Change
            {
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

/// Each path is looked up on the disk, and moat handles no other call in the meantime.
const MAX_PATHS_PER_CALL: usize = 1_000;

fn too_many_paths(count: usize) -> String {
    format!("The call names {count} paths, more than the {MAX_PATHS_PER_CALL} that moat checks in one call. Split it")
}

fn without_duplicates(mut paths: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    paths.retain(|path| seen.insert(path.clone()));
    paths
}

/// The call as a server sees it that decodes JSON text in its arguments.
fn with_decoded_json(call: &ToolCallParams) -> Option<ToolCallParams> {
    let arguments = decode_json_strings(call.arguments.as_ref()).ok()??;
    Some(ToolCallParams {
        arguments: Some(arguments),
        ..call.clone()
    })
}

/// The call as shown to the operator. The files come first: long content could push them out of view.
fn summarize_call(call: &ToolCallParams) -> String {
    if let Some(args) = &call.arguments {
        let mut paths = Vec::new();
        let as_written = !is_git_tool(&call.name);
        extract_paths_with_ignored_keys(args, &mut paths, &[], &[], as_written);
        if let Ok(Some(decoded)) = decode_json_strings(call.arguments.as_ref()) {
            let shown = std::mem::take(&mut paths);
            extract_paths_with_ignored_keys(&decoded, &mut paths, &[], &[], as_written);
            // Files in JSON text first: they are the harder ones to see in the call below.
            let known: std::collections::HashSet<&String> = shown.iter().collect();
            paths.retain(|path| !known.contains(path));
            paths.extend(shown);
        }
        paths.retain(|path| !path.is_empty());
        let more = paths.len().saturating_sub(5);
        paths.truncate(5);
        let mut files = paths.join(", ");
        if more > 0 {
            files.push_str(&format!(" and {more} more"));
        }
        if !files.is_empty() {
            files = format!(" [{files}] ");
        }
        format!(
            "{}{files}({})",
            call.name,
            serde_json::to_string(args).unwrap_or_default()
        )
    } else {
        format!("{}()", call.name)
    }
}

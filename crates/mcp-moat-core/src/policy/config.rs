//! Policy configuration as read from `moat.toml`, with its defaults.
use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Remove common credential variables before starting a wrapped server.
    #[serde(default = "default_scrub_env")]
    pub scrub_env: bool,

    /// Exact environment names that may be inherited despite scrubbing.
    #[serde(default)]
    pub pass_env: Vec<String>,

    /// Inherit only base process variables and pass_env.
    #[serde(default)]
    pub clear_env: bool,

    #[serde(default = "default_allowed_paths")]
    pub allowed_paths: Vec<PathBuf>,

    #[serde(default = "default_read_only")]
    pub read_only: bool,

    /// If true, even ordinary writes inside allowed_paths require operator approval
    #[serde(default = "default_require_approval_on_write")]
    pub require_approval_on_write: bool,

    #[serde(default = "default_blocked_commands")]
    pub blocked_commands: Vec<String>,

    #[serde(default = "default_always_allow_tools")]
    pub always_allow_tools: Vec<String>,

    /// Path to forensic JSONL audit log file (optional)
    #[serde(default)]
    pub audit_log: Option<PathBuf>,

    /// Level of detail recorded in audit log (Full, DecisionsOnly, ViolationsOnly)
    #[serde(default)]
    pub audit_level: AuditLevel,

    /// If true, runs in monitor/audit-only mode (violations and approvals are observed without blocking or prompting)
    #[serde(default)]
    pub monitor_mode: bool,

    /// Custom modifying/write tools to be treated as destructive
    #[serde(default)]
    pub custom_modifying_tools: Vec<String>,

    /// Custom read-only tools to always allow
    #[serde(default)]
    pub custom_always_allow_tools: Vec<String>,

    /// Custom argument keys containing file/directory paths
    #[serde(default)]
    pub custom_path_keys: Vec<String>,

    /// Tools that take no file path although their name looks like a file tool (`get-sum`,
    /// `read_counter`). Without this list, a call of such a tool is blocked because no path can
    /// be verified. List only tools you know.
    #[serde(default)]
    pub non_file_tools: Vec<String>,

    /// Argument keys that never contain file paths, although their name suggests it
    /// (for example `target: "HEAD~1"` of a git diff). Their values are not checked as paths, for
    /// every tool. This is an operator decision; presets ignore keys for their own tools only.
    #[serde(default)]
    pub ignore_path_keys: Vec<String>,

    /// Argument keys that are not paths for one tool only (tool name -> keys). Filled by presets
    /// for the tools of the preset. Not read from `moat.toml`.
    #[serde(skip)]
    pub tool_ignore_path_keys: HashMap<String, Vec<String>>,

    /// Custom argument keys containing commands to execute
    #[serde(default)]
    pub custom_command_keys: Vec<String>,

    /// Regex patterns for prohibited destructive commands
    #[serde(default)]
    pub blocked_commands_regex: Vec<String>,

    /// If true, compacts bloated `tools/list` JSON schemas and prunes modifying tools in `read_only` mode
    #[serde(default)]
    pub compact_schemas: bool,

    /// Optional context-window budget (in bytes) per tool/resource output text block
    #[serde(default)]
    pub max_output_bytes: Option<usize>,

    /// Extra JSON-RPC method names (exact match) forwarded in addition to the standard MCP
    /// client-to-server methods. Any other method is refused.
    #[serde(default)]
    pub allowed_methods: Vec<String>,

    /// Tools hidden from `tools/list` discovery and blocked on `tools/call`
    #[serde(default)]
    pub hidden_tools: Vec<String>,

    /// Additional files that must never be modified without operator approval.
    /// The CLI adds the active `--config` file here automatically.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_files: Vec<PathBuf>,

    /// Names of files and folders that no call may use, neither to read nor to write (`.env`,
    /// `*.pem`, `secrets`). `*` stands for any characters; case does not matter. Empty by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_files: Vec<String>,

    /// Masks long Base64 runs in server output as possible secrets. Off by default because it
    /// also masks image and audio data, lockfile hashes, long identifiers and public keys.
    #[serde(default)]
    pub dlp_base64_heuristic: bool,

    /// Named presets for specific MCP server types (filesystem, git, fetch, sqlite, memory, postgres, playwright)
    #[serde(default)]
    pub presets: HashMap<String, PresetConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PresetConfig {
    #[serde(default)]
    pub allowed_paths: Option<Vec<PathBuf>>,

    #[serde(default)]
    pub read_only: Option<bool>,

    #[serde(default)]
    pub require_approval_on_write: Option<bool>,

    #[serde(default)]
    pub blocked_commands: Option<Vec<String>>,

    #[serde(default)]
    pub blocked_commands_regex: Option<Vec<String>>,

    #[serde(default)]
    pub always_allow_tools: Option<Vec<String>>,

    #[serde(default)]
    pub custom_modifying_tools: Option<Vec<String>>,

    #[serde(default)]
    pub custom_always_allow_tools: Option<Vec<String>>,

    #[serde(default)]
    pub custom_path_keys: Option<Vec<String>>,

    /// Tools of this preset that take no path although their name looks like a file tool.
    #[serde(default)]
    pub non_file_tools: Option<Vec<String>>,

    #[serde(default)]
    pub ignore_path_keys: Option<Vec<String>>,

    #[serde(default)]
    pub custom_command_keys: Option<Vec<String>>,

    #[serde(default)]
    pub compact_schemas: Option<bool>,

    #[serde(default)]
    pub max_output_bytes: Option<usize>,

    #[serde(default)]
    pub hidden_tools: Option<Vec<String>>,
}

pub(super) fn default_allowed_paths() -> Vec<PathBuf> {
    vec![PathBuf::from(".")]
}

pub(super) fn default_scrub_env() -> bool {
    true
}

pub(super) fn default_read_only() -> bool {
    false
}

pub(super) fn default_require_approval_on_write() -> bool {
    // Ordinary in-jail files auto-allow, but sensitive in-jail files (moat.toml, .git) still require approval!
    false
}

pub(super) fn default_blocked_commands() -> Vec<String> {
    vec![
        "rm -rf /".to_string(),
        ":(){ :|:& };:".to_string(),
        "mkfs".to_string(),
        "dd if=/dev/zero".to_string(),
        "format c:".to_string(),
        "powershell -enc".to_string(),
        "powershell -encodedcommand".to_string(),
        "powershell -e".to_string(),
        "powershell -ec".to_string(),
        "powershell /e".to_string(),
        "powershell /ec".to_string(),
        "pwsh -enc".to_string(),
        "pwsh -encodedcommand".to_string(),
        "pwsh -e".to_string(),
        "pwsh -ec".to_string(),
        "pwsh /e".to_string(),
        "pwsh /ec".to_string(),
    ]
}

pub(super) fn default_always_allow_tools() -> Vec<String> {
    vec![
        "list_directory".to_string(),
        "read_file".to_string(),
        "search_files".to_string(),
        "grep".to_string(),
    ]
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            scrub_env: true,
            pass_env: Vec::new(),
            clear_env: false,
            allowed_paths: default_allowed_paths(),
            read_only: default_read_only(),
            require_approval_on_write: default_require_approval_on_write(),
            blocked_commands: default_blocked_commands(),
            always_allow_tools: default_always_allow_tools(),
            audit_log: None,
            audit_level: AuditLevel::default(),
            monitor_mode: false,
            custom_modifying_tools: Vec::new(),
            custom_always_allow_tools: Vec::new(),
            custom_path_keys: Vec::new(),
            non_file_tools: Vec::new(),
            ignore_path_keys: Vec::new(),
            tool_ignore_path_keys: HashMap::new(),
            custom_command_keys: Vec::new(),
            blocked_commands_regex: Vec::new(),
            compact_schemas: false,
            max_output_bytes: None,
            allowed_methods: Vec::new(),
            hidden_tools: Vec::new(),
            protected_files: Vec::new(),
            blocked_files: Vec::new(),
            dlp_base64_heuristic: false,
            presets: HashMap::new(),
        }
    }
}

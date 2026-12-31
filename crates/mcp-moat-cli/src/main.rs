mod live;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use mcp_moat_core::{
    create_audit_checkpoint, verify_audit_log_with_checkpoint, verify_audit_log_with_options,
    AuditCheckpoint, AuditDecision, AuditEvent, AuditLevel, AuditVerificationStatus, CodegenFormat,
    Decision, Explanation, PolicyConfig, PolicyEngine, TokenOptimizer, ToolCallParams,
    VerificationReport,
};
use mcp_moat_proxy::ProxyServer;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// `println!` without a panic when the reader closes the pipe (`moat audit query | head`).
macro_rules! println {
    ($($arg:tt)*) => {
        print_line(format_args!($($arg)*))
    };
}

#[derive(Parser, Debug)]
#[command(
    name = "moat",
    author = "Gencay",
    version,
    about = "Policy proxy for MCP servers: checks tool calls, masks known secret formats, optional audit log",
    long_about = "mcp-moat sits between an MCP client and an MCP server (stdio).\nIt checks tool calls against a policy, masks known secret formats in server output,\nasks the operator before sensitive actions and can write an audit log.\nIt is not a sandbox. See SECURITY.md for known limits."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Wrap and guard an MCP server command
    Wrap {
        /// Allowed root directory for filesystem access (can specify multiple)
        #[arg(long = "allow", short = 'a')]
        allow: Vec<PathBuf>,

        /// Enforce strict read-only mode (blocks any modifying tools)
        #[arg(long = "read-only")]
        read_only: bool,

        /// Automatically deny actions requiring operator approval without interactive TTY prompt
        #[arg(long = "no-prompt")]
        no_prompt: bool,

        /// Require explicit operator approval for writes within allowed directories
        #[arg(long = "require-approval")]
        require_approval: bool,

        /// Run in monitor-only / audit-only mode without blocking or prompting
        #[arg(long = "monitor", alias = "audit-only")]
        monitor: bool,

        /// File path for SHA-256 tamper-evident forensic audit log
        #[arg(long = "audit-log")]
        audit_log: Option<PathBuf>,

        /// Granularity of audit logging: full, decisions_only, or violations_only
        #[arg(long = "audit-level", value_parser = ["full", "decisions_only", "violations_only"])]
        audit_level: Option<String>,

        /// Preconfigured security preset (filesystem, git, fetch, sqlite, memory, postgres, playwright); repeatable
        #[arg(long = "preset", short = 'p')]
        preset: Vec<String>,

        /// Compact outbound tool schemas and strip verbose metadata to save prompt tokens
        #[arg(long = "compact-schemas")]
        compact_schemas: bool,

        /// Maximum byte budget for tool/resource outputs before context-window truncation
        #[arg(long = "max-output-bytes")]
        max_output_bytes: Option<usize>,

        /// Hide and block specific tools from the LLM agent (can specify multiple)
        #[arg(long = "hide-tool")]
        hide_tool: Vec<String>,

        /// Path to custom moat.toml configuration file
        #[arg(long = "config", short = 'c')]
        config: Option<PathBuf>,

        /// Ignore a moat.toml in the current directory and use the built-in defaults
        #[arg(long = "no-config", conflicts_with = "config")]
        no_config: bool,

        /// The MCP server command and arguments to execute
        #[arg(raw = true, required = true)]
        server_command: Vec<String>,
    },

    /// Show the policy decision for one tool call or resource read, and the rule behind it
    #[command(group(clap::ArgGroup::new("target").required(true).args(["tool", "resource"])))]
    Explain {
        /// Path to custom moat.toml configuration file (defaults to ./moat.toml)
        #[arg(long = "config", short = 'c')]
        config: Option<PathBuf>,
        /// Ignore a moat.toml in the current directory and use the built-in defaults
        #[arg(long = "no-config", conflicts_with = "config")]
        no_config: bool,
        /// Preconfigured security preset (filesystem, git, fetch, sqlite, memory, postgres, playwright); repeatable
        #[arg(long = "preset", short = 'p')]
        preset: Vec<String>,
        /// Allowed root directory, as for `wrap` (can specify multiple)
        #[arg(long = "allow", short = 'a')]
        allow: Vec<PathBuf>,
        /// Decide as `wrap --read-only` does
        #[arg(long = "read-only")]
        read_only: bool,
        /// Decide as `wrap --require-approval` does
        #[arg(long = "require-approval")]
        require_approval: bool,
        /// Explain as `wrap --monitor` would see it (decisions are logged, not enforced)
        #[arg(long = "monitor")]
        monitor: bool,
        /// Hide and block specific tools from the LLM agent (can specify multiple)
        #[arg(long = "hide-tool")]
        hide_tool: Vec<String>,
        /// Decide as `wrap --audit-log` does: the log is a protected file
        #[arg(long = "audit-log")]
        audit_log: Option<PathBuf>,
        /// Print the explanation as JSON
        #[arg(long = "json")]
        json: bool,
        /// Tool name of the call to explain
        #[arg(long = "tool")]
        tool: Option<String>,
        /// Tool arguments as a JSON object
        #[arg(long = "args", requires = "tool")]
        args: Option<String>,
        /// Resource URI of a resources/read to explain
        #[arg(long = "resource")]
        resource: Option<String>,
    },

    /// Initialize a default moat.toml configuration file
    Init {
        /// Output path for configuration file
        #[arg(default_value = "moat.toml")]
        path: PathBuf,

        /// Overwrite file if it already exists
        #[arg(long = "force", short = 'f')]
        force: bool,
    },

    /// Validate a configuration file and policy engine without starting a server
    Check {
        /// Path to custom moat.toml configuration file (defaults to ./moat.toml)
        #[arg(long = "config", short = 'c')]
        config: Option<PathBuf>,
        /// Ignore a moat.toml in the current directory and validate the built-in defaults
        #[arg(long = "no-config", conflicts_with = "config")]
        no_config: bool,
    },

    /// Generate shell completion scripts for moat
    Completion {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Compile MCP tools/list schemas into compact Code-Mode SDK stubs (TypeScript, Python, or Markdown)
    Codegen {
        /// Output format: ts, python, or compact-md
        #[arg(long = "format", short = 'f', default_value = "ts")]
        format: String,

        /// Read tools/list JSON response from a file instead of spawning an MCP server
        #[arg(long = "from-json")]
        from_json: Option<PathBuf>,

        /// Optional file path to write the generated Code-Mode stubs (defaults to stdout)
        #[arg(long = "output", short = 'o')]
        output: Option<PathBuf>,

        /// Filter out modifying/write tools (read-only mode)
        #[arg(long = "read-only")]
        read_only: bool,

        /// Hide specific tools from generated bindings (can specify multiple)
        #[arg(long = "hide-tool")]
        hide_tool: Vec<String>,

        /// Preconfigured security preset (filesystem, git, fetch, sqlite, memory, postgres, playwright); repeatable
        #[arg(long = "preset", short = 'p')]
        preset: Vec<String>,

        /// Path to custom moat.toml configuration file
        #[arg(long = "config", short = 'c')]
        config: Option<PathBuf>,

        /// Ignore a moat.toml in the current directory and use the built-in defaults
        #[arg(long = "no-config", conflicts_with = "config")]
        no_config: bool,

        /// Optional MCP server command and arguments to query via stdio initialize + tools/list
        #[arg(raw = true)]
        server_command: Vec<String>,
    },

    /// Manage, query, and cryptographically verify forensic audit logs
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuditCommands {
    /// Cryptographically verify the SHA-256 hash chain of an audit log
    Verify {
        /// Path to audit log file (default: .moat/audit.jsonl)
        #[arg(default_value = ".moat/audit.jsonl")]
        path: PathBuf,
        /// Fail if a session has no end record, for example after a crash or if records at the end are missing
        #[arg(long)]
        require_seal: bool,
        /// Also check the log against a checkpoint from `moat audit checkpoint` (needs
        /// MOAT_AUDIT_KEY): a deleted, cut back or replaced log fails
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },

    /// Write a checkpoint signed with MOAT_AUDIT_KEY; keep it outside the log's directory
    Checkpoint {
        /// Path to audit log file (default: .moat/audit.jsonl)
        #[arg(default_value = ".moat/audit.jsonl")]
        path: PathBuf,
        /// Write the checkpoint to this file instead of stdout
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },

    /// Query and inspect events in an audit log
    Query {
        /// Path to audit log file (default: .moat/audit.jsonl)
        #[arg(default_value = ".moat/audit.jsonl")]
        path: PathBuf,

        /// Only display security violations / blocked calls
        #[arg(long = "violations-only")]
        violations_only: bool,

        /// Filter events by tool name
        #[arg(long = "tool")]
        tool: Option<String>,

        /// Exit with non-zero exit code (1) if security violations are detected
        #[arg(long = "strict")]
        strict: bool,
    },

    /// Tail and follow events from an audit log
    Tail {
        /// Path to audit log file (default: .moat/audit.jsonl)
        #[arg(default_value = ".moat/audit.jsonl")]
        path: PathBuf,

        /// Number of recent events to display initially
        #[arg(short = 'n', default_value = "10")]
        lines: usize,

        /// Continuously follow appended events
        #[arg(short = 'f', long = "follow")]
        follow: bool,
    },
}

fn format_audit_event(event: &AuditEvent) -> String {
    let decision_str = match &event.decision {
        Some(AuditDecision::Allow) => "ALLOW".to_string(),
        Some(AuditDecision::Block { reason }) => format!("BLOCK ({})", reason),
        Some(AuditDecision::AskOperator { summary }) => {
            let op = event.operator_decision.as_deref().unwrap_or("Pending");
            format!("ASK_OPERATOR [Operator: {}] ({})", op, summary)
        }
        None => "-".to_string(),
    };

    let tool_str = event.tool_name.as_deref().unwrap_or("-");
    let target_str = event.target_path.as_deref().unwrap_or("-");
    let dlp_str = event
        .dlp_redactions
        .map(|r| format!(" [DLP: {} redacted]", r))
        .unwrap_or_default();

    // The fields come from client requests: no control characters on the operator's terminal.
    let line = format!(
        "#{:<4} {} [{:?}] method={:<12} tool={:<12} target={:<20} -> {}{}",
        event.sequence,
        event.timestamp,
        event.direction,
        event.method,
        tool_str,
        target_str,
        decision_str,
        dlp_str
    );
    mcp_moat_tty::display_safe(&line, false)
}

fn seek_to_audit_follow_start(
    file: &mut (impl std::io::Read + std::io::Seek),
) -> std::io::Result<()> {
    use std::io::SeekFrom;

    let mut end = file.seek(SeekFrom::End(0))?;
    let mut block = [0; 8192];
    // Skip complete records and retain any unfinished record at EOF.
    while end > 0 {
        let start = end.saturating_sub(block.len() as u64);
        let bytes = &mut block[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(bytes)?;
        if let Some(newline) = bytes.iter().rposition(|&byte| byte == b'\n') {
            file.seek(SeekFrom::Start(start + newline as u64 + 1))?;
            return Ok(());
        }
        end = start;
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(())
}

/// The default settings with commented examples. The examples stand before the first table: below
/// `[presets]` they would belong to it. A key that is already there gets none, two are an error.
fn init_template(header: &str, settings: &str) -> String {
    let mut examples = String::from("# Optional settings (uncomment to customize):\n");
    for (key, value) in [
        ("scrub_env", "true"),
        ("pass_env", "[]"),
        ("clear_env", "false"),
        ("custom_path_keys", "[]"),
        ("custom_command_keys", "[]"),
        ("dlp_base64_heuristic", "false"),
    ] {
        if !settings
            .lines()
            .any(|line| line.starts_with(&format!("{key} = ")))
        {
            examples.push_str(&format!("# {key} = {value}\n"));
        }
    }
    examples.push_str(
        "# blocked_files = [\".env\", \".env.*\", \"*.pem\", \"*.key\", \"id_rsa*\", \"id_ed25519*\"]\n",
    );
    let split = settings.find("\n[").map_or(settings.len(), |at| at + 1);
    let (top, tables) = settings.split_at(split);
    format!("{header}{top}\n{examples}\n{tables}")
}

struct LoadedConfig {
    config: PolicyConfig,
    source: Option<PathBuf>,
}

/// Config file, then presets, then CLI flags: the order `wrap` and `explain` share.
fn policy_from_cli(
    config: Option<&Path>,
    no_config: bool,
    presets: &[String],
    allow: Vec<PathBuf>,
    read_only: bool,
    require_approval: bool,
    monitor: bool,
) -> Result<LoadedConfig> {
    let mut loaded = load_policy_config(config, no_config)?;
    for p_name in presets {
        loaded
            .config
            .apply_preset(p_name)
            .with_context(|| format!("Failed to apply preset '{}'", p_name))?;
    }
    if !allow.is_empty() {
        loaded.config.allowed_paths = allow;
    }
    if read_only {
        loaded.config.read_only = true;
    }
    if require_approval {
        loaded.config.require_approval_on_write = true;
    }
    if monitor {
        loaded.config.monitor_mode = true;
    }
    Ok(loaded)
}

/// Prints `moat explain` output as text or JSON.
fn print_explanation(
    explanation: &Explanation,
    target: (&str, &str),
    source: Option<&Path>,
    monitor: bool,
    json: bool,
) {
    let (verdict, reason) = match &explanation.decision {
        Decision::Allow => ("ALLOW", None),
        Decision::Block(reason) => ("BLOCK", Some(reason.as_str())),
        Decision::AskOperator { action_summary, .. } => {
            ("ASK_OPERATOR", Some(action_summary.as_str()))
        }
    };
    let source = source
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<built-in defaults>".to_string());
    if json {
        let paths: Vec<serde_json::Value> = explanation
            .checked_paths
            .iter()
            .map(|p| {
                serde_json::json!({
                    "raw": p.raw,
                    "resolved": p.resolved.as_ref().map(|r| r.display().to_string()),
                    "error": p.error,
                })
            })
            .collect();
        let value = serde_json::json!({
            "decision": verdict,
            "rule": explanation.rule,
            "reason": reason,
            target.0: target.1,
            "checked_paths": paths,
            "command": explanation.command,
            "config_source": source,
            "monitor": monitor,
            "enforced": !monitor,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("JSON value")
        );
        return;
    }
    println!("Decision: {verdict}");
    println!("Rule:     {}", explanation.rule);
    if let Some(reason) = reason {
        println!("Reason:   {reason}");
    }
    println!("{:<9} {}", format!("{}:", capitalize(target.0)), target.1);
    for path in &explanation.checked_paths {
        match (&path.resolved, &path.error) {
            (Some(resolved), _) => println!("Path:     {} -> {}", path.raw, resolved.display()),
            (None, Some(error)) => println!("Path:     {} -> rejected: {}", path.raw, error),
            (None, None) => println!("Path:     {}", path.raw),
        }
    }
    if let Some(command) = &explanation.command {
        println!("Command:  {command}");
    }
    println!("Config:   {source}");
    if monitor {
        println!("Mode:     monitor (the call is logged and forwarded, not blocked)");
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().collect::<String>() + chars.as_str())
        .unwrap_or_default()
}

/// Path contract: relative paths written in a config file are relative to that file's folder.
/// Only keys present in the file are touched, so the built-in default (`allowed_paths = ["."]`)
/// and CLI flags stay relative to the working directory.
fn resolve_config_paths(config: &mut PolicyConfig, raw: &toml::Table, config_dir: &Path) {
    let resolve = |path: &mut PathBuf| {
        if path.is_relative() {
            *path = config_dir.join(&*path);
        }
    };
    if raw.contains_key("allowed_paths") {
        config.allowed_paths.iter_mut().for_each(resolve);
    }
    if raw.contains_key("protected_files") {
        config.protected_files.iter_mut().for_each(resolve);
    }
    if raw.contains_key("audit_log") {
        config.audit_log.iter_mut().for_each(resolve);
    }
    let raw_presets = raw.get("presets").and_then(toml::Value::as_table);
    for (name, preset) in config.presets.iter_mut() {
        let has_paths = raw_presets
            .and_then(|p| p.get(name))
            .and_then(toml::Value::as_table)
            .is_some_and(|p| p.contains_key("allowed_paths"));
        if has_paths {
            preset.allowed_paths.iter_mut().flatten().for_each(resolve);
        }
    }
}

/// `wrap` and `codegen` start a server under the policy. A `moat.toml` that just lies in the
/// current directory can come with a cloned project and could turn the protection off, so it is
/// neither used nor silently ignored.
fn require_explicit_config(config: Option<&Path>, no_config: bool) -> Result<()> {
    if config.is_none() && !no_config && Path::new("moat.toml").symlink_metadata().is_ok() {
        anyhow::bail!(
            "There is a moat.toml in the current directory. If it is yours, use it with \
             `--config moat.toml`. If it came with a project, `--no-config` ignores it."
        );
    }
    Ok(())
}

fn load_policy_config(config: Option<&Path>, no_config: bool) -> Result<LoadedConfig> {
    let cfg_path = config.unwrap_or_else(|| Path::new("moat.toml"));
    let config_present = config.is_some()
        || !no_config
            && match cfg_path.symlink_metadata() {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    return Err(e).context("Failed to inspect config file 'moat.toml'");
                }
            };
    let (mut policy_config, source) = if config_present {
        let content = std::fs::read_to_string(cfg_path)
            .with_context(|| format!("Failed to read config file '{}'", cfg_path.display()))?;
        let mut parsed = toml::from_str::<PolicyConfig>(&content).with_context(|| {
            format!(
                "Failed to parse TOML in config file '{}'",
                cfg_path.display()
            )
        })?;
        let raw: toml::Table = content.parse().expect("parsed above");
        let config_dir = std::path::absolute(cfg_path)
            .with_context(|| format!("Failed to resolve config path '{}'", cfg_path.display()))?
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        resolve_config_paths(&mut parsed, &raw, &config_dir);
        (parsed, Some(cfg_path.to_path_buf()))
    } else {
        (PolicyConfig::default(), None)
    };

    if let Some(source) = &source {
        if !policy_config
            .protected_files
            .iter()
            .any(|protected| protected == source)
        {
            policy_config.protected_files.push(source.clone());
        }
    }

    Ok(LoadedConfig {
        config: policy_config,
        source,
    })
}

/// `MOAT_AUDIT_KEY` as bytes; `None` when unset, an error when set but empty.
fn audit_key() -> Result<Option<Vec<u8>>> {
    match std::env::var_os("MOAT_AUDIT_KEY") {
        Some(v) if v.is_empty() => anyhow::bail!("MOAT_AUDIT_KEY must not be empty"),
        Some(v) => Ok(Some(v.as_encoded_bytes().to_vec())),
        None => Ok(None),
    }
}

/// Prints a verification report; exits with 1 unless the log is valid.
fn report_verification(path: &Path, report: &VerificationReport, key: Option<&[u8]>) -> Result<()> {
    let verdict = match report.status() {
        AuditVerificationStatus::Valid => "PASSED",
        AuditVerificationStatus::Empty => "FAILED (EMPTY LOG)",
        AuditVerificationStatus::MissingSeal => "FAILED (SEAL MISSING)",
        AuditVerificationStatus::KeyRequired => "FAILED (KEY REQUIRED)",
        AuditVerificationStatus::Incomplete => "FAILED (INCOMPLETE)",
        _ => "FAILED (TAMPER DETECTED)",
    };
    eprintln!("[moat] Audit Log Integrity Check: {}", verdict);
    eprintln!("  Path:                  {}", path.display());
    eprintln!("  Verified Records:      {}", report.total_records);
    if report.is_valid {
        let algo = if key.is_some() {
            "HMAC-SHA256"
        } else {
            "SHA-256"
        };
        eprintln!("  Cryptographic Chain:   INTACT ({})", algo);
        return Ok(());
    }
    if let Some(seq) = report.tampered_sequence {
        eprintln!("  Tampered Sequence:     #{}", seq);
    }
    if let Some(err) = &report.error_message {
        eprintln!(
            "  Error Details:         {}",
            mcp_moat_tty::display_safe(err, false)
        );
    }
    std::process::exit(1);
}

const MAX_CHECKPOINT_BYTES: u64 = 1024 * 1024;

fn read_bounded_checkpoint_bytes(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("Failed to open checkpoint '{}'", path.display()))?;
    if !file.metadata()?.is_file() {
        anyhow::bail!("Checkpoint path '{}' is not a regular file", path.display());
    }
    let mut buf = Vec::new();
    file.take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed to read checkpoint '{}'", path.display()))?;
    if (buf.len() as u64) > MAX_CHECKPOINT_BYTES {
        anyhow::bail!(
            "Checkpoint '{}' exceeds maximum allowed size (1 MiB)",
            path.display()
        );
    }
    Ok(buf)
}

fn print_line(line: std::fmt::Arguments<'_>) {
    if let Err(error) = writeln!(std::io::stdout(), "{line}") {
        if error.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("[moat] Error: Cannot write the output: {error}");
            std::process::exit(1);
        }
        // Like any program ended by SIGPIPE.
        std::process::exit(141);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Write diagnostics to stderr only to keep stdout clean for JSON-RPC
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::from_default_env())
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr())),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init { path, force } => {
            if path.symlink_metadata().is_ok() && !force {
                eprintln!(
                    "[moat] Error: File '{}' already exists. Use --force to overwrite.",
                    path.display()
                );
                std::process::exit(1);
            }
            let default_config = PolicyConfig::default();
            let header = "# Default mcp-moat configuration (generated by `moat init`).\n# Edit allowed_paths, presets, and audit settings as needed; validate with `moat check`.\n\n";
            std::fs::write(
                &path,
                init_template(header, &toml::to_string_pretty(&default_config)?),
            )?;
            eprintln!(
                "[moat] Initialized default configuration at: {}",
                path.display()
            );
            Ok(())
        }
        Commands::Check { config, no_config } => {
            let loaded = load_policy_config(config.as_deref(), no_config)?;
            let source = loaded
                .source
                .as_deref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "<built-in defaults>".to_string());

            for root in &loaded.config.allowed_paths {
                if !root.exists() {
                    anyhow::bail!("Allowed path does not exist: {}", root.display());
                }
                if !root.is_dir() {
                    anyhow::bail!("Allowed path is not a directory: {}", root.display());
                }
            }

            if let Some(audit_log) = &loaded.config.audit_log {
                if audit_log.is_dir() {
                    anyhow::bail!(
                        "audit_log must be a file path, not a directory: {}",
                        audit_log.display()
                    );
                }
                if let Some(parent) = audit_log.parent().filter(|p| !p.as_os_str().is_empty()) {
                    // `wrap` creates missing folders.
                    let existing = parent
                        .ancestors()
                        .find(|folder| folder.symlink_metadata().is_ok());
                    if existing.is_some_and(|folder| !folder.is_dir()) {
                        anyhow::bail!("audit_log parent is not a directory: {}", parent.display());
                    }
                }
            }

            // protected_files come from the operator, not from the agent, so the lexical rules for
            // tool-call paths (8.3 short names, UNC) do not apply. Windows temp and profile paths
            // such as C:\Users\RUNNER~1\... are legitimate here, and the --config file is added
            // to this list automatically.

            let engine = PolicyEngine::new(loaded.config)
                .with_context(|| format!("Invalid policy configuration from {source}"))?;

            println!("Config OK: {source}");
            println!("Allowed roots: {}", engine.allowed_roots_summary());
            if engine.config().monitor_mode {
                println!("Monitor mode: calls are logged, NOT blocked.");
            }
            Ok(())
        }
        Commands::Explain {
            config,
            no_config,
            preset,
            allow,
            read_only,
            require_approval,
            monitor,
            hide_tool,
            audit_log,
            json,
            tool,
            args,
            resource,
        } => {
            let mut loaded = policy_from_cli(
                config.as_deref(),
                no_config,
                &preset,
                allow,
                read_only,
                require_approval,
                monitor,
            )?;
            for ht in hide_tool {
                if !loaded.config.hidden_tools.contains(&ht) {
                    loaded.config.hidden_tools.push(ht);
                }
            }
            if audit_log.is_some() {
                loaded.config.audit_log = audit_log;
            }
            let source = loaded.source.clone();
            let monitor = loaded.config.monitor_mode;
            let policy = PolicyEngine::new(loaded.config)?;
            let (explanation, target) = match (tool, resource) {
                (Some(name), _) => {
                    let arguments = args
                        .map(|a| {
                            let val = serde_json::from_str::<serde_json::Value>(&a)
                                .context("--args must be JSON")?;
                            if mcp_moat_core::has_duplicate_json_keys(&a) {
                                anyhow::bail!("--args contains duplicate JSON keys");
                            }
                            Ok::<_, anyhow::Error>(val)
                        })
                        .transpose()?;
                    let call = ToolCallParams {
                        name: name.clone(),
                        arguments,
                    };
                    (policy.explain_tool_call(&call), ("tool", name))
                }
                (None, Some(uri)) => (policy.explain_resource_read(&uri), ("resource", uri)),
                (None, None) => unreachable!("clap requires --tool or --resource"),
            };
            print_explanation(
                &explanation,
                (target.0, &target.1),
                source.as_deref(),
                monitor,
                json,
            );
            Ok(())
        }
        Commands::Completion { shell } => {
            let mut command = Cli::command();
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut command, "moat", &mut script);
            println!("{}", String::from_utf8_lossy(&script).trim_end());
            Ok(())
        }
        Commands::Wrap {
            allow,
            read_only,
            no_prompt,
            require_approval,
            monitor,
            audit_log,
            audit_level,
            compact_schemas,
            max_output_bytes,
            hide_tool,
            config,
            no_config,
            preset,
            server_command,
        } => {
            require_explicit_config(config.as_deref(), no_config)?;
            if server_command.is_empty() {
                eprintln!("[moat] Error: No server command specified to wrap.");
                std::process::exit(1);
            }

            let loaded = policy_from_cli(
                config.as_deref(),
                no_config,
                &preset,
                allow,
                read_only,
                require_approval,
                monitor,
            )?;
            if let Some(source) = &loaded.source {
                eprintln!("[moat] Policy file: {}", source.display());
            }
            let mut policy_config = loaded.config;
            if policy_config.monitor_mode {
                eprintln!("[moat] Monitor mode: calls are logged, NOT blocked.");
            }
            if let Some(path) = audit_log {
                policy_config.audit_log = Some(path);
            }
            if let Some(level_str) = audit_level {
                if let Ok(lvl) = level_str.parse::<AuditLevel>() {
                    policy_config.audit_level = lvl;
                }
            }
            if compact_schemas {
                policy_config.compact_schemas = true;
            }
            if let Some(m) = max_output_bytes {
                if m == 0 {
                    eprintln!("[moat] Warning: --max-output-bytes 0 disables output truncation.");
                }
                policy_config.max_output_bytes = Some(m);
            }
            for ht in hide_tool {
                if !policy_config.hidden_tools.contains(&ht) {
                    policy_config.hidden_tools.push(ht);
                }
            }

            let policy = PolicyEngine::new(policy_config)?;
            let proxy = if no_prompt {
                ProxyServer::with_console(policy, None)
            } else {
                ProxyServer::new(policy)
            };

            let cmd = &server_command[0];
            let args = &server_command[1..];

            let exit_code = match proxy.wrap_and_run(cmd, args).await {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("[moat] Error: {}", e);
                    std::process::exit(1);
                }
            };
            std::process::exit(exit_code);
        }
        Commands::Codegen {
            format,
            from_json,
            output,
            read_only,
            hide_tool,
            preset,
            config,
            no_config,
            server_command,
        } => {
            require_explicit_config(config.as_deref(), no_config)?;
            let codegen_format = match format.parse::<CodegenFormat>() {
                Ok(fmt) => fmt,
                Err(e) => {
                    eprintln!("[moat] Error: {}", e);
                    std::process::exit(1);
                }
            };

            let mut policy_config = load_policy_config(config.as_deref(), no_config)?.config;

            for p_name in &preset {
                policy_config
                    .apply_preset(p_name)
                    .with_context(|| format!("Failed to apply preset '{}'", p_name))?;
            }
            if read_only {
                policy_config.read_only = true;
            }
            for ht in hide_tool {
                if !policy_config.hidden_tools.contains(&ht) {
                    policy_config.hidden_tools.push(ht);
                }
            }

            let policy = PolicyEngine::new(policy_config)?;

            let tools_json: serde_json::Value = if let Some(json_path) = from_json {
                let content = std::fs::read_to_string(&json_path).with_context(|| {
                    format!("Failed to read JSON file '{}'", json_path.display())
                })?;
                let parsed: serde_json::Value =
                    serde_json::from_str(&content).with_context(|| {
                        format!("Failed to parse JSON in '{}'", json_path.display())
                    })?;
                let has_next_cursor = parsed
                    .get("result")
                    .and_then(|r| r.get("nextCursor"))
                    .or_else(|| parsed.get("nextCursor"))
                    .and_then(|c| c.as_str())
                    .is_some_and(|c| !c.is_empty());
                if has_next_cursor {
                    eprintln!(
                        "[moat:codegen] Warning: '{}' contains a nextCursor; this static JSON snapshot may omit subsequent tool pages.",
                        json_path.display()
                    );
                }
                parsed
            } else if !server_command.is_empty() {
                use std::process::Stdio;
                use tokio::process::Command as TokioCommand;

                let cmd = &server_command[0];
                let args = &server_command[1..];

                let executable = mcp_moat_proxy::command::resolve_command(cmd.as_ref())
                    .with_context(|| format!("Failed to resolve MCP server '{}'", cmd))?;
                let mut child_command = TokioCommand::new(executable);
                mcp_moat_core::child_env::configure_child(
                    child_command.as_std_mut(),
                    policy.config(),
                );
                #[cfg(any(unix, windows))]
                mcp_moat_proxy::process::prepare(&mut child_command);
                let mut child = child_command
                    .args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .with_context(|| format!("Failed to spawn MCP server '{}'", cmd))?;
                #[cfg(any(unix, windows))]
                let child_job = match mcp_moat_proxy::process::attach_and_resume(&mut child) {
                    Ok(job) => job,
                    Err(error) => {
                        let _ = child.wait().await;
                        return Err(error.into());
                    }
                };

                let found_tools = tokio::select! {
                    code = mcp_moat_proxy::stop_signal() => Err(code),
                    found = async {
                    let mut stdin = child.stdin.take().context("Failed to open child stdin")?;
                    let stdout = child.stdout.take().context("Failed to open child stdout")?;
                    let mut reader = tokio::io::BufReader::new(stdout);
                    tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        live::fetch_tools(&mut stdin, &mut reader, cmd),
                    )
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("Timed out waiting for codegen responses from '{}'", cmd)
                    })?
                    } => Ok(found),
                };
                let _ = child.start_kill();
                #[cfg(any(unix, windows))]
                drop(child_job);
                let _ = child.wait().await;

                match found_tools {
                    Ok(found) => found?,
                    Err(code) => std::process::exit(code),
                }
            } else {
                eprintln!("[moat] Error: Either --from-json <path> or a server command (-- <cmd>) is required for codegen.");
                std::process::exit(1);
            };

            let report =
                match TokenOptimizer::compile_code_mode(&tools_json, &policy, codegen_format) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[moat] Error compiling Code-Mode stubs: {}", e);
                        std::process::exit(1);
                    }
                };

            if let Some(out_path) = output {
                std::fs::write(&out_path, &report.output).with_context(|| {
                    format!("Failed to write codegen output to '{}'", out_path.display())
                })?;
            } else {
                println!("{}", report.output);
            }

            eprintln!(
                "[moat:codegen] Compiled {} tools ({} filtered by policy) | Raw schema: {} B (~{} tokens) -> Code-Mode: {} B (~{} tokens) | Saved {:.1}% tokens",
                report.tools_included,
                report.tools_filtered,
                report.raw_bytes,
                report.raw_estimated_tokens,
                report.compiled_bytes,
                report.compiled_estimated_tokens,
                report.savings_percent
            );
            Ok(())
        }
        Commands::Audit { action } => match action {
            AuditCommands::Verify {
                path,
                require_seal,
                checkpoint,
            } => {
                let key = audit_key()?;
                let result = match &checkpoint {
                    Some(checkpoint_path) => {
                        let key = key.as_deref().context(
                            "MOAT_AUDIT_KEY is required to verify against a signed checkpoint",
                        )?;
                        let bytes = read_bounded_checkpoint_bytes(checkpoint_path)?;
                        let checkpoint: AuditCheckpoint = serde_json::from_slice(&bytes)
                            .with_context(|| {
                                format!("Invalid checkpoint '{}'", checkpoint_path.display())
                            })?;
                        if !path.exists() {
                            return report_verification(
                                &path,
                                &VerificationReport {
                                    total_records: 0,
                                    is_valid: false,
                                    status: AuditVerificationStatus::Tampered,
                                    tampered_sequence: None,
                                    error_message: Some(format!(
                                        "Audit log is missing, but the checkpoint records {} entries",
                                        checkpoint.total_records
                                    )),
                                },
                                Some(key),
                            );
                        }
                        let reader = BufReader::new(File::open(&path).with_context(|| {
                            format!("Failed to open audit log '{}'", path.display())
                        })?);
                        verify_audit_log_with_checkpoint(reader, key, require_seal, &checkpoint)
                    }
                    None => {
                        if !path.exists() {
                            eprintln!(
                                "[moat] Error: Audit log file '{}' does not exist.",
                                path.display()
                            );
                            std::process::exit(1);
                        }
                        let reader = BufReader::new(File::open(&path).with_context(|| {
                            format!("Failed to open audit log '{}'", path.display())
                        })?);
                        verify_audit_log_with_options(reader, key.as_deref(), require_seal)
                    }
                };
                match result {
                    Ok(report) => report_verification(&path, &report, key.as_deref()),
                    Err(e) => {
                        eprintln!("[moat] Error verifying audit log: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            AuditCommands::Checkpoint { path, output } => {
                let key = audit_key()?
                    .context("MOAT_AUDIT_KEY is required to sign an audit checkpoint")?;
                let reader =
                    BufReader::new(File::open(&path).with_context(|| {
                        format!("Failed to open audit log '{}'", path.display())
                    })?);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match create_audit_checkpoint(reader, &key, format!("{now}Z")) {
                    Ok(checkpoint) => {
                        let json = serde_json::to_string_pretty(&checkpoint)?;
                        match output {
                            Some(out) => {
                                match std::fs::symlink_metadata(&out) {
                                    Ok(meta) => {
                                        if meta.file_type().is_symlink() {
                                            anyhow::bail!(
                                                "Refusing to follow symlink at checkpoint path '{}'",
                                                out.display()
                                            );
                                        }
                                        if !meta.file_type().is_file() {
                                            anyhow::bail!(
                                                "'{}' exists and is no checkpoint; it is not overwritten",
                                                out.display()
                                            );
                                        }
                                        // A checkpoint is never written over anything else, above
                                        // all not over the log, also not through a hard link.
                                        let is_existing_checkpoint = read_bounded_checkpoint_bytes(
                                            &out,
                                        )
                                        .ok()
                                        .is_some_and(|old| {
                                            serde_json::from_slice::<AuditCheckpoint>(&old).is_ok()
                                        });
                                        if !is_existing_checkpoint {
                                            anyhow::bail!(
                                                "'{}' exists and is no checkpoint; it is not overwritten",
                                                out.display()
                                            );
                                        }
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => {
                                        return Err(e).with_context(|| {
                                            format!(
                                                "Failed to inspect checkpoint path '{}'",
                                                out.display()
                                            )
                                        });
                                    }
                                }
                                let file_name = out
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("checkpoint");
                                let tmp = out.with_file_name(format!(
                                    ".{file_name}.tmp.{}",
                                    std::process::id()
                                ));
                                let mut options = std::fs::OpenOptions::new();
                                options.write(true).create_new(true);
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::OpenOptionsExt;
                                    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                                }
                                let write_res = (|| -> Result<()> {
                                    let mut file = options.open(&tmp).with_context(|| {
                                        format!(
                                            "Failed to create temp checkpoint '{}'",
                                            tmp.display()
                                        )
                                    })?;
                                    file.write_all(format!("{json}\n").as_bytes())
                                        .with_context(|| {
                                            format!(
                                                "Failed to write checkpoint '{}'",
                                                out.display()
                                            )
                                        })?;
                                    file.flush().with_context(|| {
                                        format!("Failed to flush checkpoint '{}'", out.display())
                                    })?;
                                    file.sync_all().with_context(|| {
                                        format!("Failed to sync checkpoint '{}'", out.display())
                                    })?;
                                    drop(file);
                                    std::fs::rename(&tmp, &out).with_context(|| {
                                        format!("Failed to replace checkpoint '{}'", out.display())
                                    })?;
                                    Ok(())
                                })();
                                if let Err(err) = write_res {
                                    let _ = std::fs::remove_file(&tmp);
                                    return Err(err);
                                }
                                eprintln!(
                                    "[moat] Checkpoint of {} records in {} sessions written to {}",
                                    checkpoint.total_records,
                                    checkpoint.sessions.len(),
                                    out.display()
                                );
                            }
                            None => println!("{json}"),
                        }
                        Ok(())
                    }
                    Err(report) => {
                        eprintln!("[moat] Refusing to checkpoint a log that does not verify.");
                        report_verification(&path, &report, Some(&key))
                    }
                }
            }
            AuditCommands::Query {
                path,
                violations_only,
                tool,
                strict,
            } => {
                if !path.exists() {
                    eprintln!(
                        "[moat] Error: Audit log file '{}' does not exist.",
                        path.display()
                    );
                    std::process::exit(1);
                }
                let file = File::open(&path)
                    .with_context(|| format!("Failed to open audit log '{}'", path.display()))?;
                let mut reader = BufReader::new(file);

                let mut matched_count = 0;
                let mut violation_count = 0;
                let mut malformed_count = 0;
                let mut line_buf = Vec::new();
                // Half a record can end inside a character, so invalid UTF-8 is no read error.
                loop {
                    match mcp_moat_core::audit::read_bounded_audit_line(
                        &mut reader,
                        &mut line_buf,
                        mcp_moat_core::audit::MAX_AUDIT_LINE_BYTES,
                    )? {
                        mcp_moat_core::audit::BoundedLineRead::Eof => break,
                        mcp_moat_core::audit::BoundedLineRead::TooLong => {
                            malformed_count += 1;
                            eprintln!(
                                "[moat] Warning: Malformed audit record encountered (line exceeds 16 MiB)."
                            );
                            continue;
                        }
                        mcp_moat_core::audit::BoundedLineRead::Line => {}
                    }
                    let line = String::from_utf8_lossy(&line_buf);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }

                    match serde_json::from_str::<AuditEvent>(trimmed) {
                        Ok(event) => {
                            let is_violation = event
                                .decision
                                .as_ref()
                                .map(|d| d.is_violation())
                                .unwrap_or(false)
                                || matches!(
                                    event.operator_decision.as_deref(),
                                    Some("Deny" | "MonitorForwarded" | "MonitorBypass")
                                )
                                || event.dlp_redactions.unwrap_or(0) > 0;

                            if violations_only && !is_violation {
                                continue;
                            }

                            if let Some(target_tool) = &tool {
                                if event.tool_name.as_deref() != Some(target_tool.as_str()) {
                                    continue;
                                }
                            }

                            if is_violation {
                                violation_count += 1;
                            }

                            println!("{}", format_audit_event(&event));
                            matched_count += 1;
                        }
                        Err(e) => {
                            malformed_count += 1;
                            eprintln!(
                                "[moat] Warning: Malformed audit record encountered: {}",
                                mcp_moat_tty::display_safe(&e.to_string(), false)
                            );
                        }
                    }
                }

                if matched_count == 0 {
                    eprintln!("[moat] No audit events matched the filter.");
                }

                if strict && (violation_count > 0 || malformed_count > 0) {
                    std::process::exit(1);
                }

                Ok(())
            }
            AuditCommands::Tail {
                path,
                lines,
                follow,
            } => {
                if !path.exists() {
                    eprintln!(
                        "[moat] Error: Audit log file '{}' does not exist.",
                        path.display()
                    );
                    std::process::exit(1);
                }
                let file = File::open(&path)
                    .with_context(|| format!("Failed to open audit log '{}'", path.display()))?;
                let mut reader = BufReader::new(file);
                let mut line_buf = Vec::new();

                use std::collections::VecDeque;

                const MAX_TAIL_LINE_BYTES: usize = 16 * 1024 * 1024;
                let mut discarding_long_line = false;

                if lines > 0 {
                    use std::io::BufRead;
                    let mut ring_buffer = VecDeque::new();
                    loop {
                        let available = reader.fill_buf()?;
                        if available.is_empty() {
                            if !follow && !discarding_long_line && !line_buf.is_empty() {
                                if !line_buf.trim_ascii().is_empty() {
                                    if ring_buffer.len() == lines {
                                        ring_buffer.pop_front();
                                    }
                                    ring_buffer.push_back(std::mem::take(&mut line_buf));
                                } else {
                                    line_buf.clear();
                                }
                            }
                            break;
                        }
                        let (consume, got_nl) = match available.iter().position(|&b| b == b'\n') {
                            Some(pos) => (pos + 1, true),
                            None => (available.len(), false),
                        };
                        if discarding_long_line {
                            reader.consume(consume);
                            if got_nl {
                                discarding_long_line = false;
                            }
                            continue;
                        }
                        if line_buf.len().saturating_add(consume) > MAX_TAIL_LINE_BYTES {
                            eprintln!(
                                "[moat] Warning: Dropping oversized audit tail line (>16 MB)."
                            );
                            line_buf.clear();
                            discarding_long_line = !got_nl;
                            reader.consume(consume);
                            continue;
                        }
                        line_buf.extend_from_slice(&available[..consume]);
                        reader.consume(consume);
                        if got_nl {
                            if !line_buf.trim_ascii().is_empty() {
                                if ring_buffer.len() == lines {
                                    ring_buffer.pop_front();
                                }
                                ring_buffer.push_back(std::mem::take(&mut line_buf));
                            } else {
                                line_buf.clear();
                            }
                        }
                    }

                    for line in &ring_buffer {
                        match serde_json::from_slice::<AuditEvent>(line) {
                            Ok(event) => println!("{}", format_audit_event(&event)),
                            Err(e) => eprintln!(
                                "[moat] Warning: Malformed audit record: {}",
                                mcp_moat_tty::display_safe(&e.to_string(), false)
                            ),
                        }
                    }
                }

                if follow {
                    use tokio::io::AsyncBufReadExt;

                    let mut file = reader.into_inner();
                    if lines == 0 {
                        seek_to_audit_follow_start(&mut file)?;
                    }
                    let mut reader = tokio::io::BufReader::new(tokio::fs::File::from_std(file));
                    loop {
                        match reader.fill_buf().await {
                            Ok([]) => {
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            }
                            Ok(available) => {
                                let (consume, got_nl) =
                                    match available.iter().position(|&b| b == b'\n') {
                                        Some(pos) => (pos + 1, true),
                                        None => (available.len(), false),
                                    };
                                if discarding_long_line {
                                    reader.consume(consume);
                                    if got_nl {
                                        discarding_long_line = false;
                                    }
                                    continue;
                                }
                                if line_buf.len().saturating_add(consume) > MAX_TAIL_LINE_BYTES {
                                    eprintln!(
                                        "[moat] Warning: Dropping oversized audit tail line (>16 MB)."
                                    );
                                    line_buf.clear();
                                    discarding_long_line = !got_nl;
                                    reader.consume(consume);
                                    continue;
                                }
                                line_buf.extend_from_slice(&available[..consume]);
                                reader.consume(consume);
                                if got_nl {
                                    if !line_buf.trim_ascii().is_empty() {
                                        match serde_json::from_slice::<AuditEvent>(&line_buf) {
                                            Ok(event) => println!("{}", format_audit_event(&event)),
                                            Err(e) => eprintln!(
                                                "[moat] Warning: Malformed audit record: {}",
                                                mcp_moat_tty::display_safe(&e.to_string(), false)
                                            ),
                                        }
                                    }
                                    line_buf.clear();
                                }
                            }
                            Err(e) => {
                                eprintln!("[moat] Error reading audit tail: {}", e);
                                break;
                            }
                        }
                    }
                }
                Ok(())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::seek_to_audit_follow_start;
    use std::io::Cursor;

    #[test]
    fn audit_follow_without_history_starts_at_the_unfinished_record() {
        let history = b"complete event\n";
        let mut input = history.to_vec();
        input.resize(input.len() + 16_384, b'x');
        for (bytes, expected_offset) in [
            (input.as_slice(), history.len() as u64),
            (history.as_slice(), history.len() as u64),
            (b"unfinished first event".as_slice(), 0),
            (b"".as_slice(), 0),
        ] {
            let mut file = Cursor::new(bytes);
            seek_to_audit_follow_start(&mut file).unwrap();
            assert_eq!(file.position(), expected_offset);
        }
    }
}

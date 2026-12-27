<div align="center">

<img alt="mcp-moat logo: a castle tower inside a moat with a bridge" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-logo.svg" width="140">

# mcp-moat (`moat`)

[![Crates.io](https://img.shields.io/crates/v/mcp-moat.svg)](https://crates.io/crates/mcp-moat)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/gencay-e/mcp-moat/blob/main/LICENSE)
[![CI](https://github.com/gencay-e/mcp-moat/actions/workflows/ci.yml/badge.svg)](https://github.com/gencay-e/mcp-moat/actions/workflows/ci.yml)
[![gencay-e/mcp-moat MCP server](https://glama.ai/mcp/servers/gencay-e/mcp-moat/badges/score.svg)](https://glama.ai/mcp/servers/gencay-e/mcp-moat)

</div>

A policy proxy for MCP servers, written in Rust. `moat` sits between an MCP client (for example Claude Desktop, Claude Code, Cursor) and an MCP server that talks JSON-RPC over stdio. It checks tool calls against a policy, masks secrets in server output, can ask the operator before sensitive actions, and can reduce the size of tool schemas and outputs.

<img alt="moat sits between an MCP client such as Claude Desktop, Claude Code or Cursor and an MCP server, talks stdio to both, checks paths and commands, masks secrets, asks the operator on the terminal and writes a hash-chained audit log" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-flow.svg" width="900">

`moat` only sees calls to the server it wraps. The built-in file and shell tools of a client such as Claude Code or Cursor do not pass through it; restrict those in the client. `moat` filters stdio traffic and prompts the operator, but it does not sandbox the server process itself. Read [SECURITY.md](https://github.com/gencay-e/mcp-moat/blob/main/SECURITY.md) for what it does not protect against, and [CHANGELOG.md](https://github.com/gencay-e/mcp-moat/blob/main/CHANGELOG.md) for the changes in each release.

## Try it

Needs Rust 1.88 or newer; for prebuilt binaries see [Install](#install). No MCP server or client is needed for this check:

```text
$ cargo install --locked mcp-moat
$ moat explain --tool read_file --args '{"path": "../.ssh/id_ed25519"}'
Decision: BLOCK
Rule:     path_jail
Reason:   Policy violation: Directory traversal sequence '..' is prohibited
```

Then put it in front of a server in Claude Desktop, Claude Code, Cursor or VS Code: [quickstart](https://github.com/gencay-e/mcp-moat/blob/main/docs/quickstart.md).

---

## What it does

<img alt="Four example tool calls: reading a file inside the project is allowed and a secret in it is masked, reading ../.ssh is blocked, writing project/.env and a shell command with a pipe both ask the operator" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-example.svg" width="900">

<img alt="Terminal recording of a scripted MCP client behind moat: moat masks a key in project/notes.md, blocks a read of ../.ssh/id_ed25519, denies a write to project/.env because --no-prompt is set, and moat audit verify reports the hash chain as intact" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-demo.gif" width="900">

A real run of moat in front of `@modelcontextprotocol/server-filesystem`, allowed folder `/srv/demo/project`. The verdict lines are shortened from moat's responses; `scripts/demo.py` drives the run and checks each line against the real output. The scripted MCP client read `notes.md` (which holds a key), tried to read `../.ssh/id_ed25519` outside the folder, and tried to write `project/.env`, which was denied because `--no-prompt` is set:

```text
$ moat audit query audit.jsonl --violations-only
#4 [Outbound] method=dlp_redaction -> - [DLP: 4 redacted]
#5 [Inbound]  method=tools/call   tool=read_file    -> BLOCK (Path outside boundary: path '/srv/demo/.ssh/id_ed25519' is not within allowed root '/srv/demo/project')
#6 [Inbound]  method=tools/call   tool=write_file   target=/srv/demo/project/.env -> ASK_OPERATOR [Operator: Deny] (Attempted modification of protected configuration/hook: /srv/demo/project/.env. Call: write_file [/srv/demo/project/.env] ({"content":"X=1","path":"/srv/demo/project/.env"}))

$ moat audit verify audit.jsonl
[moat] Audit Log Integrity Check: PASSED
  Path:                  audit.jsonl
  Verified Records:      7
  Cryptographic Chain:   INTACT (SHA-256)
```

The output is from a run of `scripts/demo.py` and is shortened (timestamps and empty columns removed, the temporary folder replaced by `/srv/demo`). The scripted MCP client got `OPENAI_API_KEY=[MCP-MOAT-REDACTED-SECRET]` instead of the key.

### Policy checks

* **Path jail.** File paths in tool calls must stay inside the directories given with `--allow` (or `allowed_paths` in `moat.toml`). Paths with `..`, percent-encoded or double-encoded traversal, and `file://` URIs for `resources/read` and `resources/subscribe` are checked the same way. The jail is checked first: a call with a path outside the jail is blocked whatever the tool name or the other arguments are, also when it carries a command.
* **UNC and NT paths.** Paths starting with `\\`, `//`, `\??\`, `/??/`, `\device\` or `/device/` are rejected before any file system access, as are the `\GLOBAL??\`, `\GLOBALROOT\`, `\DosDevices\`, `\SystemRoot\`, `\BaseNamedObjects\`, `\ArcName\` and `\KernelObjects\` namespaces. Separators are normalized first, so mixed forms such as `\/?\C:\` are caught too. This is a text check. It has not been verified against a real SMB or NTLM scenario on Windows.
* **Protected files.** Writes to files such as `.git`, `.gitmodules`, `.gitconfig`, `.env`, `moat.toml`, `.vscode`, `.github`, the audit log, SSH keys and AWS credentials always need operator approval. moat goes by the tool name: a tool you allowed yourself also asks if its name does not say that it only reads, but one like `get_or_create` counts as reading; name it in `custom_modifying_tools`. The file passed to `--config` is added to this list automatically, so an agent cannot rewrite the policy that guards it.
* **Read-only mode.** `--read-only` blocks tools that look like they modify files, based on tool name prefixes and suffixes, and tools listed in `custom_modifying_tools`.
* **Blocked commands.** `blocked_commands` rules are tokenized: whitespace is collapsed, path prefixes such as `/bin/rm` are resolved to the program name, and combined short flags are compared as sets. `blocked_commands_regex` patterns are checked against shell segments and recognized nested wrappers. The matcher covers `sh`/`bash`/`zsh -c`, `cmd /c`, `powershell`/`pwsh -c`, and process wrappers such as `env`, `nohup`, `nice`, `timeout`, and `xargs`. Examples such as `sh -c 'rm -rf /'` and `echo ok && bash -c 'rm -rf /'` match an anchored destructive regex. `rm -rf /tmp/build` still goes to the operator prompt. The matcher is not a complete shell parser; see [SECURITY.md](https://github.com/gencay-e/mcp-moat/blob/main/SECURITY.md).
* **Shell metacharacters.** `;`, `&&`, `||`, and `|` separate command segments for blocked-command checks. Other syntax and expansion can still require operator approval. PowerShell encoded-command flags are blocked.
* **Reserved device names.** Path segments such as `CON`, `NUL`, `AUX`, `COM1` are rejected on all platforms. On Linux and macOS this also rejects real directories with these names.
* **Symlinks and hardlinks.** The jail resolves existing path components, including symlinks and Windows junctions, and rejects hardlinked files on Unix and Windows. Path changes between the check and the server's use remain possible.
* **Batch requests.** JSON-RPC batch arrays are rejected.

### Secret masking

Output from the server (`stdout` and `stderr`) is scanned and known secret formats are replaced with `[MCP-MOAT-REDACTED-SECRET]`. Covered formats include OpenAI keys (including `sk-proj-`, `sk-svcacct-` and `sk-admin-`), Anthropic, DeepSeek, Mistral (with `mistral` context), Perplexity, Voyage AI, Cohere, Google AI Studio keys, GitHub tokens, GitLab tokens, Slack tokens, Stripe keys, npm and PyPI tokens, Hugging Face tokens, AWS access keys and temporary session keys (`ASIA...`), AWS secret access keys next to `aws` or `secret`, bearer tokens, passwords in connection strings (`scheme://user:password@host`), assignments such as `password=` or `SMTP_PASS=`, and PEM private keys, also if only their beginning or end was read. Unicode-escaped variants (`\u0073\u006b-...`) are decoded before matching.

`dlp_base64_heuristic = true` in `moat.toml` also masks long Base64 and Base64url runs with upper case, lower case and digits. It is off by default because it also masks image and audio data, file paths, lockfile hashes, long identifiers and public keys, which breaks those responses.

Not covered: secrets in other formats, Base64-encoded secrets (unless the heuristic is on; `read_media_file` returns any file as Base64), and secrets split across several messages.

### Operator prompts

For actions that need approval, `moat` asks on the terminal device directly (`/dev/tty` on Unix, `CONIN$` on Windows), so the JSON-RPC stream on stdin and stdout is not disturbed. A `write_file` call is shown with a diff. Under `require_approval_on_write`, `[a]llow always` is scoped to the tool and the canonical target path (or complete target-path set); it does not grant tool-wide or summary-wide permission. A write without a target path cannot receive a persistent approval. Without `require_approval_on_write`, `[a]llow always` applies to every later call of that tool in the session; for a protected file such as `.env` it covers only the identical call. Shell commands are remembered only for the exact command. With `--no-prompt`, every action that needs approval is denied.

### Stream handling

* A line longer than 16 MB from the server is dropped and reported to the client as a JSON-RPC error. A client line of that size is answered with an error and ends the session.
* `stderr` of the child process is drained in its own task, so the child cannot block on a full pipe. Colors and control characters are removed. While an approval prompt is open, the output waits (up to 1 MB) and appears after the answer.
* `ping` requests are passed on with priority.
* On Ctrl+C the child process is terminated and `moat` exits with code 130.
* `--monitor` (alias `--audit-only`) does not block. It forwards everything and logs what would have been blocked. The terminal diagnostic names the tool and a fixed category (for example "path outside allowed folder"), never the path from the request.

### Audit log

`--audit-log <file>` writes one JSON line per event. Each line contains a `prev_hash` field that links to the previous entry in the same session. Each session starts with a fixed genesis hash. `moat audit verify <file>` checks each session's chain.

Set `MOAT_AUDIT_KEY` to authenticate new entries with a domain-separated HMAC-SHA256. Verify with the same key using `moat audit verify <file>`; `--require-seal` also requires a final `session_end` event for every session. The wrapped server does not inherit `MOAT_AUDIT_KEY`.

Without a key, an attacker who can rewrite the log can recompute its hashes. A keyed log detects changes without the key, but key loss prevents verification. Records name their `hash_algorithm`, so verifying a keyed log without the key reports `KEY REQUIRED` instead of a tamper. A record cut off by an interrupted write at the end of the file reports `INCOMPLETE`. The chain alone cannot detect deletion of the whole file or a whole session: `moat audit checkpoint <file> -o <checkpoint.json>` writes a checkpoint signed with `MOAT_AUDIT_KEY`; keep it somewhere else, and `moat audit verify <file> --checkpoint <checkpoint.json>` then fails if the log was deleted, cut back before the checkpoint or replaced. Do not treat the log as tamper-proof evidence. Previews in the log are passed through secret masking.

The chain detects changing or reordering an entry in a session.

If the audit log cannot be written, the call is not forwarded (fail closed).

Other commands: `moat audit query <file> --violations-only`, `moat audit query <file> --tool <name>`, `moat audit tail <file> -f`.

### Schema and output reduction (`--compact-schemas`, `--max-output-bytes`, `--hide-tool`)

* `--compact-schemas` removes metadata such as `$schema`, `title`, `examples`, `default` and long descriptions from `tools/list` responses while preserving `tool.annotations`. With `--read-only`, tools that modify files are removed from the list.
* `--max-output-bytes <N>` cuts text output of a tool or resource to N bytes and adds a marker.
* `--hide-tool <name>` removes a tool from `tools/list` and blocks calls to it.

How much this saves depends on the server. No fixed percentage is claimed.

### Code generation (`moat codegen`)

Reads `tools/list` from a running server or from a JSON file, applies the policy (hidden tools, read-only), and writes TypeScript declarations (`--format ts`), Python stubs (`--format python`) or a Markdown table (`--format compact-md`).

---

## Install

```bash
cargo install --locked mcp-moat
```

### From a release

1. Download the archive for your system and `SHA256SUMS` from the [Releases page](https://github.com/gencay-e/mcp-moat/releases).
2. Check the hash.

   Linux:
   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```

   macOS:
   ```bash
   shasum -a 256 -c SHA256SUMS --ignore-missing
   ```

   Windows (PowerShell): compare the output of
   ```powershell
   Get-FileHash .\moat-windows-x86_64.zip -Algorithm SHA256
   ```
   with the line in `SHA256SUMS`.
3. Unpack the archive and put `moat` (`moat.exe`) on your `PATH`.

Archives are built for Linux x86_64, macOS aarch64, macOS x86_64 and Windows x86_64. From 0.5.0 on, the archives and `SHA256SUMS` carry a GitHub build provenance attestation (`gh attestation verify <file> --repo gencay-e/mcp-moat`); there is no separate signature.

### From source

```bash
cargo build --release --locked --bin moat
```

The binary is `target/release/moat` (`moat.exe` on Windows).

---

## Usage

Create a default `moat.toml` in the current directory:

```bash
moat init
```

Use it with `moat wrap --config moat.toml ...`. The examples below are for a folder without a `moat.toml`; if there is one, add `--config moat.toml` or `--no-config`. Everything after `--` is the server command.

```bash
# Filesystem server, limited to the current directory
moat wrap --preset filesystem -- npx -y @modelcontextprotocol/server-filesystem .

# Git server
moat wrap --preset git -- uvx mcp-server-git

# Read-only
moat wrap --preset filesystem --read-only -- npx -y @modelcontextprotocol/server-filesystem .

# No prompts: deny everything that needs approval (for CI)
moat wrap --preset filesystem --no-prompt -- npx -y @modelcontextprotocol/server-filesystem .

# With audit log
moat wrap --preset filesystem --audit-log .moat/audit.jsonl --audit-level full -- npx -y @modelcontextprotocol/server-filesystem .
```

Presets: `filesystem`, `git`, `fetch`, `sqlite`, `memory`, `postgres`, `playwright`.

### Configuration (`moat.toml`)

`wrap`, `explain` and `codegen` accept repeatable `--preset` flags. `wrap` and `codegen` do not start if there is a `moat.toml` in the current directory and neither `--config` nor `--no-config` is given: the file could have come with a cloned project and turn the protection off. `check` and `explain` read `./moat.toml` by default and also accept `--no-config` (and `--hide-tool` on `explain`). Keep the file outside projects that you did not write yourself.

Relative paths written in the file (`allowed_paths`, `audit_log`, `protected_files` and `allowed_paths` of presets under `[presets.<name>]`) are resolved against the folder that contains the file, so a config works the same from any working directory. Paths from command-line flags such as `--allow`, and the built-in default (`allowed_paths = ["."]` when the key is missing), stay relative to the current working directory. Built-in presets do not change `allowed_paths` and never turn off `read_only` or `require_approval_on_write` from the file.

`schemas/moat.schema.json` is a JSON Schema for the file. Editors with TOML schema support (Taplo, Even Better TOML) validate and complete keys when the file starts with:

```text
#:schema https://raw.githubusercontent.com/gencay-e/mcp-moat/main/schemas/moat.schema.json
```

```toml
# Allowed root paths for filesystem access.
allowed_paths = ["."]

# Block all tools that look like they modify files. moat goes by the name of the tool: a tool such
# as merge_pull_request or kill_process that you add to always_allow_tools still runs.
read_only = false

# Require operator approval for writes inside allowed directories.
# Protected files always require approval.
require_approval_on_write = false

# Remove common secret variables from the wrapped server's environment.
scrub_env = true
# Add only the named variables needed by the server.
# pass_env = ["NODE_OPTIONS", "CUSTOM_SETTING"]
# Start with only a small base environment plus pass_env entries.
clear_env = false

# Shell command patterns that are blocked (tokenized match).
blocked_commands = [
    "rm -rf /",
    ":(){ :|:& };:",
    "mkfs",
    "dd if=/dev/zero",
    "format c:",
    "powershell -enc",
]

# Tools that never need approval. A tool that moat does not know is blocked until it is listed
# here (or covered by a preset). custom_modifying_tools only classifies a tool, it does not allow it.
always_allow_tools = [
    "list_directory",
    "read_file",
    "search_files",
    "grep",
]

# Tools with a file-like name (get_*, read_*, ...) that take no path, for example "get-sum".
# Otherwise they are blocked, because moat finds no path to check.
# non_file_tools = ["get-sum"]

# Argument names that look like paths but are not. Ignored for every tool. The git and memory
# presets ignore their keys for their own tools only.
# ignore_path_keys = ["target"]

# Argument names of your own tools that hold a path. moat knows common names (path, file, source,
# *_path, *_file, ...). In a tool you allow yourself it also checks values that are clearly a path
# (/etc/passwd, ../x, ~/x, C:\\x). It cannot recognize a plain name such as "notes.txt" under an
# unknown argument name; list that name here.
# custom_path_keys = ["document", "image"]

# Argument names of your own tools that hold a command. moat knows common names (command, cmd, argv,
# *_command, script, code, ...). List any other name before you add such a tool to
# always_allow_tools: a command it does not recognize runs without a question.
# custom_command_keys = ["instruction"]

compact_schemas = false
# max_output_bytes = 16384
hidden_tools = []

# Extra JSON-RPC methods to forward (exact match). Only the standard MCP client-to-server
# methods are forwarded by default; any other method is refused (-32601).
# allowed_methods = ["x/vendor_method"]

# Mask long Base64 runs as possible secrets. Off by default, see "Secret masking".
# dlp_base64_heuristic = false

# Extra files that always require approval to write. Always included: the active --config file,
# .env, .git, .ssh, .vscode, .github and the settings of MCP clients and agents (.mcp.json,
# .claude, .cursor, ...). Reading them is allowed, see SECURITY.md.
# protected_files = ["important.txt"]

# Files and folders the agent may neither read nor change, by name ("*" = any characters, case does
# not matter). Off by default. Limits: a tool that searches a folder or shows git history can still
# return their content, see SECURITY.md.
# blocked_files = [".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "secrets"]
```

### Validate a configuration (`moat check`)

`moat check` parses the TOML, verifies that every `allowed_paths` entry exists and is a directory, checks the audit-log path, and compiles the blocked-command regexes. It does not start a server.

```bash
moat check
moat check --config ./configs/strict.toml
```

The command prints `Config OK: <source>` and the resolved allowed roots. It exits non-zero with a specific error when a path or regex is invalid.

### Explain a decision (`moat explain`)

`moat explain` shows what the policy would do with one call, without starting a server. It takes the same `--config`, `--preset`, `--allow`, `--read-only`, `--require-approval` and `--monitor` options as `wrap` and runs the same checks:

```bash
moat explain --config moat.toml --tool write_file --args '{"path": "src/main.rs", "content": "x"}'
moat explain --config moat.toml --resource file:///home/me/project/notes.md --json
```

The output names the decision (`ALLOW`, `ASK_OPERATOR` or `BLOCK`), the rule that made it (for example `path_jail`, `unknown_tool`, `blocked_command`, `protected_file`, `read_only`), each checked path with its resolved form or the reason it was rejected, a command argument if there is one, and the config file that was used.

### Shell completions (`moat completion`)

```bash
moat completion bash
moat completion zsh
moat completion fish
moat completion powershell
```

Pipe the output to your shell's completion directory, for example:

```bash
moat completion bash > ~/.local/share/bash-completion/completions/moat
```

### MCP clients

Step-by-step setups for Claude Desktop, Claude Code, Cursor and VS Code with a shared `moat.toml`: [docs/quickstart.md](https://github.com/gencay-e/mcp-moat/blob/main/docs/quickstart.md).

### Claude Desktop

GUI clients like Claude Desktop and Cursor do not attach a terminal, so pass `--no-prompt` (otherwise actions requiring approval are denied automatically).

Edit `claude_desktop_config.json` (Windows: `%APPDATA%\Claude\`, macOS: `~/Library/Application Support/Claude/`):

```json
{
  "mcpServers": {
    "protected-filesystem": {
      "command": "C:\\path\\to\\moat.exe",
      "args": [
        "wrap",
        "--allow", "C:\\Projects\\MyProject",
        "--no-prompt",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:\\Projects\\MyProject"
      ]
    }
  }
}
```

### Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "guarded-git": {
      "command": "moat",
      "args": ["wrap", "--preset", "git", "--allow", "${workspaceFolder}", "--read-only", "--no-prompt", "--", "uvx", "mcp-server-git"]
    }
  }
}
```

If your project has a `moat.toml`, add `"--config", "/path/to/moat.toml"` or `"--no-config"` after `"wrap"`.

---

## Tested against real MCP servers

`scripts/real_server_check.py` exercises eight real MCP servers: filesystem, everything, memory, git, SQLite, fetch, PostgreSQL and Playwright. It checks environment filtering, path jail enforcement and audit verification with `--require-seal`. It needs Node.js, Python, git, `uvx` for Python servers, Docker for PostgreSQL and a local Chrome, Chromium or Edge executable for Playwright.

* `@modelcontextprotocol/server-filesystem`: reads inside and outside the jail, `..`, a Windows junction escape, protected files, read-only mode, secret masking and audit chain.
* `mcp-server-git`: this server does not restrict itself. It reads any repository you name. mcp-moat keeps it inside the allowed folder, including relative file lists such as `files: ["src/main.rs"]`, which are checked against `repo_path`.
* `@modelcontextprotocol/server-everything`: a tool that dumps the environment (`get-env`) has its secrets masked; tools that are not on the allow list are blocked.
* `@modelcontextprotocol/server-memory`, `mcp-server-sqlite` and `mcp-server-fetch`: real-server reads and unattended-write behavior are checked; fetch uses a local HTTP fixture and the test-only `--allow-private-ips` option.

Server versions are pinned in the script: `@modelcontextprotocol/server-filesystem@2.3.0`, `@modelcontextprotocol/server-everything@2.3.0`, `@modelcontextprotocol/server-memory@2.1.1`, `mcp-server-git==2026.12.18`, `mcp-server-sqlite==2025.4.25` with MCP SDK 1.26.0, `mcp-server-fetch==2026.11.11`, `@modelcontextprotocol/server-postgres@0.6.2` with `postgres:17.6-alpine`, and `@playwright/mcp@0.0.85`. Update pins deliberately and rerun the checks; other servers and versions are not covered.

### Good to know

* **Order of checks.** (1) hidden tool, (2) path jail for every path argument, (3) file tool without a path, (4) modifying tool in read-only mode, or with the placeholder of a masked secret in an argument, (5) tool that is not authorized and does not modify, (6) blocked command, (7) any other command argument, (8) modifying tool with a protected file, `require_approval_on_write` (also without a path) or no authorization. The first match wins; the full table is in `docs/security-model.md`. A path outside the jail is always a block, never a prompt.
* **Authorization.** A tool is allowed without the operator only if it is listed in `always_allow_tools` or `custom_always_allow_tools`, is enabled by a preset, or has the exact name of a tool of `@modelcontextprotocol/server-filesystem` (`read_file`, `read_text_file`, `read_media_file`, `read_multiple_files`, `write_file`, `edit_file`, `append_file`, `copy_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `move_file`, `search_files`, `get_file_info`, `list_allowed_directories`). A name that only looks like a file tool (`read_*`, `write_*`, `get_*`) or a look-alike (`rm`, `cat`, `shred`, `delete_file`) never authorizes a tool. An unlisted tool that modifies needs operator approval (denied with `--no-prompt`), any other unlisted tool is blocked. List the tool in `always_allow_tools` or `custom_always_allow_tools` to allow it.
* **Classification is not authorization.** `custom_modifying_tools` marks a tool as modifying: `--read-only` blocks it and it counts as a write. It does not allow the tool. Add the tool to `always_allow_tools` as well if it should run without a prompt.
* **Commands.** A call with a command argument is never allowed automatically. It is blocked (blocked command) or needs operator approval. A tool that is not authorized and does not modify is blocked before its command is looked at.
* **Tools without a path.** Tools with a file-like name that take no path (`get-sum`) need `non_file_tools = ["get-sum"]`, otherwise mcp-moat blocks them because it finds no path to check. This includes calls without arguments. `list_allowed_directories` is exempt. `non_file_tools` does not allow a tool; paths that are present are still checked. Also list your own writing tools that take no path, such as `deploy`: with `require_approval_on_write`, "always" then covers one call only. The presets list their own pathless tools (see below).
* **URLs and paths.** Only local paths and `file://` URIs are checked as paths. An `http://` or `https://` URL in a URL argument (`url`, `uri`, `href`, `*_url`) is not a path and is not jail-checked. The tool that fetches it must still be authorized (listed or enabled by a preset). An `http(s)` URL in a path argument (`path`, `file`) is rejected, and `file://` URLs and bare paths in a URL argument are jail-checked.
* **Presets.** `filesystem`: read tools and the standard filesystem tools are allowed, `delete_file` needs approval. `git`: read tools, `git_add`, `git_commit` and `git_create_branch` are allowed; `git_checkout`, `git_push`, `git_reset` and `git_merge` need approval. `fetch`: sets `read_only`, so `http_post`, `http_put`, `http_delete` and `http_patch` are blocked; `fetch`, `http_get`, `read_url` and `web_search` are allowed. `sqlite`: `read_query`, `list_tables`, `describe_table` and `show_schema` are allowed, `write_query`, `execute_query`, `create_table`, `drop_table` and `append_insight` need approval. `memory`: `read_graph`, `search_nodes` and `open_nodes` are allowed, the tools that create, delete or add need approval. `postgres`: `read_query`, `list_tables`, `describe_table` and `show_schema` are allowed; writes need approval. `@modelcontextprotocol/server-postgres` exposes a generic `query` tool that needs approval even for `SELECT`. `playwright`: navigation, snapshots, search, console and network lists are allowed as long as they get no filename. Clicks, input, `browser_evaluate`, uploads, downloads, screenshots and any result written to a file need approval. The pinned Playwright server does not expose a download tool. The pathless tools of `sqlite`, `memory`, `fetch` and `postgres` are exempted from the path requirement by their preset, not by their name. Without the preset they are unknown tools.
* Argument names that look like paths but are not can be listed in `ignore_path_keys`. That is an operator decision: the keys are ignored for every tool of the policy. The presets ignore keys for their own tools only: git for `target`, `revision`, `branch_name` and similar (on `git_*` tools), memory for `from` and `to` (on the memory tools).
* New files in directories that do not exist yet are checked through the deepest existing ancestor. Remaining segments must pass strict lexical validation.

## Platform tests

The CI test matrix runs unit tests on Linux, macOS and Windows (plus `scripts/real_server_check.py` against 8 real MCP servers on Linux). Unix fixtures cover symlink resolution and hardlinks; Windows fixtures cover directory junctions, NT namespace paths and hardlinks. Locally, `scripts/windows_console_check.py` verifies Windows ConPTY terminal approval, Ctrl+C exit code 130 and child process cleanup.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```

Two PowerShell scripts drive the release binary against the built-in mock server (`cargo build --release --bin moat --example mock_server` first):

* `scripts/redteam_simulation.ps1`: 33 attack cases (UNC and NT paths, shell injection, traversal, read-only mode, audit log).
* `scripts/dry_run_simulation.ps1`: monitor mode and the `--strict` audit gate.

They default to the Windows paths under `target\release`. On Linux and macOS pass `-MoatPath`/`-MockServerPath` (redteam) or `-MoatBin`/`-MockBin` (dry run).

Crates:

| Crate | Content |
|---|---|
| `mcp-moat-core` | policy engine, path checks, secret masking, audit chain |
| `mcp-moat-proxy` | stdio proxy, mock server for tests |
| `mcp-moat-tty` | terminal prompts, diffs, approval cache |
| `mcp-moat` | the `moat` binary |

## License

MIT, see [LICENSE](https://github.com/gencay-e/mcp-moat/blob/main/LICENSE). Created by [Gencay](https://github.com/gencay-e).

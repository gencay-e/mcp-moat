<div align="center">

<img alt="mcp-moat logo: a castle tower inside a moat with a bridge" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-logo.svg" width="140">

# mcp-moat (`moat`)

[![Crates.io](https://img.shields.io/crates/v/mcp-moat.svg)](https://crates.io/crates/mcp-moat)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/gencay-e/mcp-moat/blob/main/LICENSE)
[![CI](https://github.com/gencay-e/mcp-moat/actions/workflows/ci.yml/badge.svg)](https://github.com/gencay-e/mcp-moat/actions/workflows/ci.yml)
[![gencay-e/mcp-moat MCP server](https://glama.ai/mcp/servers/gencay-e/mcp-moat/badges/score.svg)](https://glama.ai/mcp/servers/gencay-e/mcp-moat)

</div>

A policy proxy for MCP servers, written in Rust. `moat` sits between an MCP client (Claude Desktop, Claude Code, Cursor, VS Code) and an MCP server that talks over stdio. It checks every tool call against your rules before the server sees it.

<img alt="Terminal recording: moat runs in front of the filesystem server. It masks a key in project/notes.md, blocks a read of ../.ssh/id_ed25519, shows a prompt with a diff before a write to project/.env, which is answered with no, and moat audit verify reports the chain as intact" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-demo-prompt.gif" width="900">

moat 0.8.0 in front of `@modelcontextprotocol/server-filesystem`. The prompt is moat's own output. The lines with a check mark or a cross are summaries by [scripts/demo.py](https://github.com/gencay-e/mcp-moat/blob/main/scripts/demo.py), which compares them with the real responses.

* **Keeps the agent in your folders.** A path outside `--allow` is blocked, also with `..`, symlinks, encoded characters or a git repository above the folder.
* **Blocks what it does not know.** A tool runs only if you list it, a preset enables it or it is a standard file tool such as `read_file`.
* **Asks before risky calls.** Shell commands and writes to `.env`, `.git`, `.mcp.json` and similar files need your yes. With `--no-prompt` they are denied.
* **Masks secrets.** API keys, tokens and passwords in known formats are replaced before the client sees the output.
* **Writes an audit log.** Each entry is linked to the one before, and `moat audit verify` checks the chain. Set `MOAT_AUDIT_KEY` so that nobody can recompute it after a change.

`moat` is a filter and does not sandbox the server process. It only sees calls to the server it wraps: the built-in file and shell tools of a client do not pass through it. Read [SECURITY.md](https://github.com/gencay-e/mcp-moat/blob/main/SECURITY.md) for the limits.

## How it works

<img alt="An MCP client such as Claude Desktop, Claude Code, Cursor or VS Code sends a tool call to moat. moat checks paths and commands, blocks unknown tools, masks secrets in the output and asks before risky calls. If the call is allowed, it goes on to the MCP server. moat asks on your terminal and writes a hash-chained audit log" src="https://raw.githubusercontent.com/gencay-e/mcp-moat/main/docs/images/moat-flow.svg" width="900">

## Try it

Download the binary for Linux x86_64. On a Mac, use `moat-macos-aarch64.tar.gz` (Apple silicon) or `moat-macos-x86_64.tar.gz` (Intel) in both lines:

```bash
curl -fLO https://github.com/gencay-e/mcp-moat/releases/latest/download/moat-linux-x86_64.tar.gz
tar -xzf moat-linux-x86_64.tar.gz ./moat
```

Windows (PowerShell):

```powershell
curl.exe -fLO https://github.com/gencay-e/mcp-moat/releases/latest/download/moat-windows-x86_64.zip
Expand-Archive moat-windows-x86_64.zip moat
```

With Rust 1.88 or newer, `cargo install --locked mcp-moat` works too. To check the hash of a download, see [Install](#install).

Put `moat` (`moat.exe`) on your `PATH`. This check needs no server and no client:

```text
$ moat explain --tool read_file --args '{"path": "../.ssh/id_ed25519"}'
Decision: BLOCK
Rule:     path_jail
Reason:   Policy violation: Directory traversal sequence '..' is prohibited
```

In Windows PowerShell 5.1, write `\"` for every `"` inside the JSON.

Then put `moat wrap` in front of a server. Everything after `--` is the server command:

```bash
# Filesystem server, limited to the current directory
moat wrap --preset filesystem -- npx -y @modelcontextprotocol/server-filesystem .

# Git server, read-only
moat wrap --preset git --read-only -- uvx mcp-server-git

# With an audit log
moat wrap --preset filesystem --audit-log .moat/audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem .
```

There are presets for `filesystem`, `git`, `fetch`, `sqlite`, `memory`, `postgres` and `playwright`. If the current directory has a `moat.toml`, add `--config moat.toml` to use it or `--no-config` to ignore it.

## Use it in a client

Claude Code, in the project folder:

```bash
claude mcp add project-files -- moat wrap --no-prompt --no-config --preset filesystem --allow /path/to/project -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

Claude Desktop and Cursor (`mcpServers` in `claude_desktop_config.json` or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "project-files": {
      "command": "moat",
      "args": [
        "wrap", "--no-prompt", "--no-config", "--preset", "filesystem",
        "--allow", "/path/to/project",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

If `moat` is not on your `PATH`, give the full path. On Windows write paths in JSON as `C:/Projects/my-app` or with double backslashes.

These clients start servers without a terminal that you can see, so always pass `--no-prompt`: calls that need your approval are then denied. Without it, a call can wait for an answer that nobody can give.

The [quickstart](https://github.com/gencay-e/mcp-moat/blob/main/docs/quickstart.md) has all four clients, VS Code included, with a shared policy file.

## Configure it

`moat init` writes a `moat.toml` with all settings. A small one:

```toml
allowed_paths = ["/path/to/project"]

# Ask before every write, not only for protected files.
require_approval_on_write = true

# Files the agent may neither read nor change.
blocked_files = [".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*"]

# Tools of other servers. moat blocks a tool that it does not know.
always_allow_tools = ["weather", "list_issues"]

# Listed tools with a file-like name (list_*, get_*, search_*) that take no path.
non_file_tools = ["list_issues"]
```

`moat check --config moat.toml` validates the file. `moat explain` shows what moat would do with a call and why. Keep the file outside projects that you did not write yourself: a cloned project could bring its own rules.

## Install

```bash
cargo install --locked mcp-moat
```

This project has no npm package. `npx mcp-moat` runs an unrelated project with the same name.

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

## Documentation

* [Quickstart](https://github.com/gencay-e/mcp-moat/blob/main/docs/quickstart.md): setup for Claude Desktop, Claude Code, Cursor and VS Code
* [Reference](https://github.com/gencay-e/mcp-moat/blob/main/docs/reference.md): all settings, commands, checks and masked formats
* [Security](https://github.com/gencay-e/mcp-moat/blob/main/SECURITY.md): what moat does not protect against, and how to report a vulnerability
* [Security model](https://github.com/gencay-e/mcp-moat/blob/main/docs/security-model.md) and [threat model](https://github.com/gencay-e/mcp-moat/blob/main/docs/threat-model.md)
* [Changelog](https://github.com/gencay-e/mcp-moat/blob/main/CHANGELOG.md)
* [Contributing](https://github.com/gencay-e/mcp-moat/blob/main/CONTRIBUTING.md): build, tests and crates

moat is tested in CI on Linux, macOS and Windows and against [eight real MCP servers](https://github.com/gencay-e/mcp-moat/blob/main/docs/reference.md#tested-against-real-mcp-servers).

MCP Registry name: `io.github.gencay-e/mcp-moat` (mcp-name: io.github.gencay-e/mcp-moat)

## License

MIT, see [LICENSE](https://github.com/gencay-e/mcp-moat/blob/main/LICENSE). Created by [Gencay](https://github.com/gencay-e).

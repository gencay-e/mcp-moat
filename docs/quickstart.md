# Quickstart: moat in front of a client

GUI clients start MCP servers without a terminal, so `moat` cannot ask you. Always pass
`--no-prompt` there: everything that would need your approval is denied.

Each setup below wraps the filesystem server for one project folder. Replace the paths with yours.
With `moat` on your `PATH` the command is `moat`; otherwise give the full path to the binary
(`moat.exe` on Windows).

## Policy file

All clients can share one policy. Save it outside your projects, for example as `~/moat/moat.toml`:
a cloned project could bring its own `moat.toml` that turns the protection off. Each setup below
gives the project folder with `--allow`.

```toml
require_approval_on_write = true
```

With `require_approval_on_write` and `--no-prompt` the agent can only read. Remove that line to let it
change files in the project folder; writes to `.env`, `.git`, `.mcp.json`, `.claude` and similar files
stay denied. The agent can read every file in the folder, including `.env`, and only values in a
known secret format are masked. Add `blocked_files = [".env"]` to stop that. Keep other secrets outside the folder.

Check it before you start a client: `moat check --config /path/to/moat.toml`.

## Claude Desktop

Edit `claude_desktop_config.json`. It is in
`%APPDATA%\Claude\` on Windows and `~/Library/Application Support/Claude/` on macOS.

```json
{
  "mcpServers": {
    "project-files": {
      "command": "moat",
      "args": [
        "wrap", "--no-prompt", "--preset", "filesystem",
        "--config", "/path/to/moat.toml", "--allow", "/path/to/project",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

Restart Claude Desktop. The server's tools appear under the name `project-files`.

## Claude Code

Run this in the project folder:

```bash
claude mcp add project-files -- moat wrap --no-prompt --preset filesystem --config /path/to/moat.toml --allow /path/to/project -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

Check it with `claude mcp list`.

## Cursor

Project setup: `.cursor/mcp.json` in the project folder (global: `~/.cursor/mcp.json`).

```json
{
  "mcpServers": {
    "project-files": {
      "command": "moat",
      "args": [
        "wrap", "--no-prompt", "--preset", "filesystem",
        "--config", "/path/to/moat.toml", "--allow", "${workspaceFolder}",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "${workspaceFolder}"
      ]
    }
  }
}
```

## VS Code

Workspace setup: `.vscode/mcp.json`. VS Code uses `servers` instead of `mcpServers` and wants the
`type`.

```json
{
  "servers": {
    "project-files": {
      "type": "stdio",
      "command": "moat",
      "args": [
        "wrap", "--no-prompt", "--preset", "filesystem",
        "--config", "/path/to/moat.toml", "--allow", "${workspaceFolder}",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "${workspaceFolder}"
      ]
    }
  }
}
```

## Check that it works

Ask the client to read a file outside the project, for example `~/.ssh/config`. The answer must be
a `MCP-MOAT: IMMUTABLE_POLICY_VIOLATION` message, not the file. With `audit_log` set,
`moat audit query <audit log> --violations-only` shows the call. A relative `audit_log` is next to
the policy file.

To see a decision without a client:

```bash
moat explain --config /path/to/moat.toml --allow . --preset filesystem --tool read_file --args '{"path": "/etc/passwd"}'
```

In Windows PowerShell 5.1, write `\"` for every `"` inside the JSON.

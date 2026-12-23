# Security

## Reporting a vulnerability

Please report vulnerabilities privately and do not open a public issue. Use GitHub's private vulnerability reporting for `gencay-e/mcp-moat` (Security tab, "Report a vulnerability").

Supported: the latest published release.

### Response times

These are targets of a single maintainer, not guarantees.

* Acknowledgement of a report: within 72 hours.
* First assessment (severity, affected versions): within 7 days.
* Fixed release, counted from the assessment: critical (policy bypass that lets a call through, audit forgery without the key) within 7 days; high within 30 days; medium and low with the next regular release.
* The advisory is published with the fixed release. Reporters are credited unless they ask not to be.

## Known issues

Open points that are not design limits (those follow below):

* Native macOS acceptance is open. CI runs the test suite on macOS, but the real-server check runs on Linux only.
* File symlinks on Windows are not covered: creating one needs a privilege (error 1314) the test host does not have. Directory junctions, UNC paths and hardlinks are tested.
* The client setups (Claude Desktop, Cursor, VS Code) in `docs/quickstart.md` are checked by hand, not in CI.

## What mcp-moat is

A policy proxy between an MCP client and an MCP server on stdio. It reduces the damage a confused or manipulated agent can do through tool calls. It is not a sandbox and does not isolate the MCP server process. The wrapped server runs with your user's rights.

## Known limits

**Command filter**
* `blocked_commands` is tokenized before matching. Whitespace is collapsed, path prefixes are resolved to the program name (`/bin/rm` becomes `rm`) and combined short flags are compared as sets. `rm  -rf /`, `rm -r -f /`, `/bin/rm -fr /` and `sudo rm -rf /` match the default entries, while `rm -rf /tmp/build` does not and goes to the operator prompt.
* It is not a full shell parser. Blocked-command rules and regexes are checked against command segments and recognized nested wrappers, including `sh`/`bash`/`zsh -c`, `cmd /c`, `powershell`/`pwsh -c`, and `env`, `nohup`, `nice`, `timeout` and `xargs`. Variable expansion, aliases, unquoted `eval` payloads and arbitrary wrapper scripts are not resolved. Those cases still need operator review (or are denied with `--no-prompt`).
* Commands that do not match are not blocked. They go to the operator prompt. With `--no-prompt` they are denied. With `--monitor` they are forwarded.
* `;`, `&&`, `||`, and `|` are split into command segments before blocked-command matching. Do not rely on this filter as a shell parser.
* Approval is only as good as the operator reading the prompt.

**Paths**
* The jail resolves existing path components, including symlinks and Windows junctions. Existing file components are checked for hardlinks on Unix and Windows.
* Relative paths are checked against the working directory of `moat`. A server that resolves them against another folder (server-filesystem uses its own allowed directories) can read a different file than the one checked. Give the server the same folder as `moat`, not a wider one, and start `moat` in it.
* A path can change between the check and the use by the MCP server (time-of-check to time-of-use). This cannot be prevented from a proxy.
* Reserved Windows device names are rejected on every platform. The list covers `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `CONFIG$`, `COM1`-`COM9` and `LPT1`-`LPT9`, but not every reserved name. This also blocks real Linux and macOS directories with these names.
* Paths that start with `~` are rejected, because servers may expand them to the home directory. A file whose name starts with `~` can be addressed as `./~name`.
* Path segments that look like DOS 8.3 short names (`PROGRA~1`, `RUNNER~1`, `MOAT~1.TOM`) are rejected on every platform. This also rejects a legitimate Windows path with a short user name, and a git revision such as `HEAD~1` if it is passed in a path argument (the git preset avoids this for its own argument names).
* The UNC and NT namespace checks are text checks. Besides `\\`, `//`, `\??\`, `/??/`, `\device\` and `/device/`, they reject `\GLOBAL??\`, `\GLOBALROOT\`, `\DosDevices\`, `\SystemRoot\`, `\BaseNamedObjects\`, `\ArcName\` and `\KernelObjects\`. Separators are normalized first, so mixed forms such as `\/?\C:\` are caught. They have not been tested against a real NTLM or SMB attack on Windows.

* Protected files are protected against writing. Reading any file inside an allowed folder is allowed, including `.env`; only values in a known secret format are masked. Keep secrets the agent must not see outside the allowed folders, or list their file names in `blocked_files`. That stops every call that names such a file or a symlink to it. It does not look into results: a tool that searches a whole folder, or git showing a committed `.env`, can still return the content. With a git server, an agent can also stage such a file through a pattern (`.en*`) or a whole folder and read it in the diff. Keep these files in `.gitignore` or outside the folder.
* moat recognizes path arguments by their name. In tools that you allow yourself it also checks values that are clearly a path (absolute, `..`, `~/`, `file://`). It does not recognize a plain relative name under an unknown argument name. In arguments that usually hold text (`content`, `query`, `message`, `title`, `data` and similar) it only recognizes the absolute path of an existing file. List arguments that hold paths in `custom_path_keys`.

* git runs commands from the settings of the repository it works in. moat protects `.git`, asks before a write that could create or change a git directory with another name (a file named `HEAD` or `commondir`, or anything beside a `HEAD` file) or move one, and lets git tools use no such directory. A real `.git` is trusted: `git clone` does not fetch one, but an archive you unpack can bring its own `.git/config` with commands in it. moat checks a call before it runs and does not lock the files, so do not rely on it alone for a hostile repository; use a container. `git_commit` runs the hooks of the repository; a hook that calls project files (`npm test`, a script in the repository) runs what the agent wrote there. `git_checkout` writes whatever the chosen branch contains, including `.mcp.json` or `.claude`, so the git preset asks before it.

**Network and databases**
* `fetch` and `browser_navigate` are allowed for every `http` and `https` address, including `localhost`, your local network and cloud metadata addresses.
* SQL is not parsed. `read_query` relies on the server to reject statements that write.

**Secret masking**
* Only known formats are masked. Other secrets, Base64-encoded secrets and secrets split over several messages are not found.
* `dlp_base64_heuristic = true` masks long mixed-class Base64 runs. It also masks benign data such as images, file paths and hashes, so it is off by default.
* An agent sees the placeholder instead of the secret. moat blocks a write that contains `[MCP-MOAT`, the start of the placeholder and of the note about cut output, because it would destroy the real content; lines without it can still be edited.
* Masking is meant for server output. It does not stop a server from leaking data in other ways.

**Audit log**
* The hash chain detects changed, reordered or removed lines in the middle of a session.
* Set `MOAT_AUDIT_KEY` to authenticate new entries with HMAC-SHA256; supply the same key when verifying. Without a key, hashes can be recomputed. `moat audit verify --require-seal` rejects sessions without a final `session_end` entry. The chain alone cannot detect deletion of a whole session or the entire file. `moat audit checkpoint` writes an HMAC-signed checkpoint of every session's last record; stored outside the log's directory, `moat audit verify --checkpoint` detects a deleted, cut back or replaced log. Records written after the checkpoint are not covered until the next checkpoint.
* If the audit file cannot be written, the action is not forwarded (fail closed).
* Session IDs use 128 bits from the operating system random number generator.

**Configuration**
* `moat.toml` (and the old name `fence.toml`) and the file given with `--config` are protected. So are `.env`, `.git`, `.ssh`, `.vscode`, `.github`, `.husky`, `.envrc` and the settings of common MCP clients and agents (`.mcp.json`, `.claude`, `.cursor` and others). Files that hold instructions or scripts, such as `CLAUDE.md`, `AGENTS.md` or `package.json`, are not. List those, and any other file the agent should not change, in `protected_files`.
* Relative paths in a config file (`allowed_paths`, `audit_log`, `protected_files`, preset `allowed_paths`) are resolved against the config file's folder. `--allow` and built-in defaults stay relative to the working directory. Check the effective roots with `moat check --config <file>`.

**Platforms and presets**
* Unix tests cover symlinks and hardlinks. Windows tests cover directory junctions, NT namespace paths and hardlinks. The ConPTY check exercises approval input and Ctrl+C cleanup of the wrapped process tree.
* The PostgreSQL preset requires approval for the generic `query` tool exposed by `@modelcontextprotocol/server-postgres`, including `SELECT`.
* The Playwright preset allows navigation and snapshots without a filename. Evaluation, uploads, downloads, screenshots and snapshots with a filename require approval. The pinned Playwright server does not expose a download tool.

**Supply chain**
* Release archives and `SHA256SUMS` carry a GitHub build provenance attestation (`gh attestation verify <file> --repo gencay-e/mcp-moat`). There is no separate signature.
* CI checks the dependencies with `cargo deny` (`deny.toml`): RustSec advisories, yanked crates, licenses and crate sources.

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
* A command under an argument name that says nothing about it, such as `run`, is not recognized. Name it in `custom_command_keys`.
* `;`, `&&`, `||`, and `|` are split into command segments before blocked-command matching. Do not rely on this filter as a shell parser.
* A command longer than 64 KB is blocked without a prompt, and so is one of several thousand words if a rule in `blocked_commands_regex` contains `^`.
* Approval is only as good as the operator reading the prompt.

**Paths**
* The jail resolves existing path components, including symlinks and Windows junctions. Existing file components are checked for hardlinks on Unix and Windows.
* Relative paths are checked against the working directory of `moat`. A server that resolves them against another folder (server-filesystem uses its own allowed directories) can read a different file than the one checked. Give the server the same folder as `moat`, not a wider one, and start `moat` in it.
* A path can change between the check and the use by the MCP server (time-of-check to time-of-use). This cannot be prevented from a proxy.
* Reserved Windows device names are rejected on every platform. The list covers `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `CONFIG$`, `COM1`-`COM9` and `LPT1`-`LPT9`, but not every reserved name. This also blocks real Linux and macOS directories with these names.
* Paths that start with `~` are rejected, because servers may expand them to the home directory. A file whose name starts with `~` can be addressed as `./~name`.
* moat asks before a modifying tool gets an allowed folder itself as an argument, also if it is only the folder to work in (`cwd`).
* Path segments that look like DOS 8.3 short names (`PROGRA~1`, `RUNNER~1`, `MOAT~1.TOM`) are rejected on every platform. This also rejects a legitimate Windows path with a short user name, and a git revision such as `HEAD~1` if it is passed in a path argument (the git preset avoids this for its own argument names).
* The UNC and NT namespace checks are text checks. Besides `\\`, `//`, `\??\`, `/??/`, `\device\` and `/device/`, they reject `\GLOBAL??\`, `\GLOBALROOT\`, `\DosDevices\`, `\SystemRoot\`, `\BaseNamedObjects\`, `\ArcName\` and `\KernelObjects\`. Separators are normalized first, so mixed forms such as `\/?\C:\` are caught. They have not been tested against a real NTLM or SMB attack on Windows.

* Protected files are protected against writing. Reading any file inside an allowed folder is allowed, including `.env`; only values in a known secret format are masked. Keep secrets the agent must not see outside the allowed folders, or list their file names in `blocked_files`. That stops every call that names such a file or a symlink to it. It does not look into results: a tool that searches a whole folder, or git showing a committed `.env`, can still return the content. With a git server, an agent can also stage such a file through a pattern (`.en*`) or a whole folder and read it in the diff. Keep these files in `.gitignore` or outside the folder.
* moat recognizes path arguments by their name. In tools that you allow yourself it also checks values that are clearly a path (absolute, `..`, `~/`, `file://`). It does not recognize a plain relative name under an unknown argument name. The same holds for a value with line breaks that does not start like a path. In arguments that usually hold text (`content`, `query`, `message`, `title`, `data` and similar) it only recognizes the absolute path of an existing file. List arguments that hold paths in `custom_path_keys`.
* JSON text in an argument is checked like the object it contains, except in arguments that usually hold plain text (`content`, `text`, `body`, `message`, `pattern`, `sql` and similar). If a server takes an object there, moat does not see the paths in the text. Text in other arguments that starts like JSON but is not valid is blocked ("could not be verified"), because Python accepts more than the standard allows.

* git tools need the whole repository inside the allowed folders. If only a folder inside a repository is allowed, or if a git tool has no repository path and `moat` started outside the allowed folders, moat blocks it. A worktree or submodule whose `.git` file (`gitdir:`) or `commondir` points inside the allowed folders works; links or pointers outside the allowed folders are blocked.
* git runs commands from the settings of the repository it works in. moat protects `.git`, asks before a write that could create or change a git directory with another name (a file named `HEAD` or `commondir`, or anything beside a `HEAD` file) or move one, and lets git tools use no such directory. A real `.git` is trusted: `git clone` does not fetch one, but an archive you unpack can bring its own `.git/config` with commands in it. moat checks a call before it runs and does not lock the files, so do not rely on it alone for a hostile repository; use a container. `git_commit` runs the hooks of the repository; a hook that calls project files (`npm test`, a script in the repository) runs what the agent wrote there. `git_checkout` writes whatever the chosen branch contains, including `.mcp.json` or `.claude`, so the git preset asks before it.

**Resources and notifications**
* Only `file://` resources inside the allowed folders can be read. Resources with another scheme (`demo://`, `postgres://`, `ui://`) appear in the list but are always blocked.
* `subscriptions/listen` of protocol version 2026-07-28 is not forwarded, because it names resources that moat does not check. Clients then get no notice of changed lists. `allowed_methods = ["subscriptions/listen"]` turns it on.
* When moat masks something in a message, it writes the whole message again: the order of keys can change, and integers beyond 64 bits lose digits.

**Network and databases**
* `fetch` and `browser_navigate` are allowed for every `http` and `https` address, including `localhost`, your local network and cloud metadata addresses.
* SQL is not parsed. `read_query` relies on the server to reject statements that write.

**Secret masking**
* Only known formats are masked. Other secrets, passwords that contain spaces, names such as `dbPassword` in the text of a file, Base64-encoded secrets and secrets split over several messages are not found.
* `dlp_base64_heuristic = true` masks long mixed-class Base64 runs. It also masks benign data such as images, file paths and hashes, so it is off by default.
* An agent sees the placeholder instead of the secret. moat blocks a write that contains `[MCP-MOAT`, the start of the placeholder and of the note about cut output, because it would destroy the real content; lines without it can still be edited.
* Masking is meant for server output. It does not stop a server from leaking data in other ways.

**Audit log**
* The hash chain detects changed, reordered or removed lines in the middle of a session.
* Set `MOAT_AUDIT_KEY` to authenticate new entries with HMAC-SHA256; supply the same key when verifying. Without a key, hashes can be recomputed. `moat audit verify --require-seal` rejects sessions without a final `session_end` entry. The chain alone cannot detect deletion of a whole session or the entire file. `moat audit checkpoint` writes an HMAC-signed checkpoint of every session's last record; stored outside the log's directory, `moat audit verify --checkpoint` detects a deleted, cut back or replaced log. Records written after the checkpoint are not covered until the next checkpoint.
* If the audit file cannot be written, the action is not forwarded (fail closed).
* The log must stay one file: moat keeps writing to it, and after renaming or rotating it during a session `moat audit verify` reports the new file as changed. Rotate it while no session runs.
* A full disk or a crash can leave half a record. `moat audit verify` then reports the log as incomplete, also after later sessions, and still finds changes in all other records. It names the sessions without an end record: one per interrupted line is normal, more can mean deleted records. To get a valid log again, start a new file.
* Session IDs use 128 bits from the operating system random number generator.

**Configuration**
* The policy file is trusted. `wrap` does not use a `moat.toml` from the current directory without `--config`. Do not point `--config` at a file inside a project that you did not write yourself.
* `moat.toml` (and the old name `fence.toml`) and the file given with `--config` are protected. So are `.env`, `.git`, `.ssh`, `.vscode`, `.github`, `.husky`, `.envrc`, the settings of common MCP clients and agents (`.mcp.json`, `.claude`, `.cursor` and others) and those of `npx` and `uvx` (`.npmrc`, `uv.toml`). Files that hold instructions or scripts, such as `CLAUDE.md`, `AGENTS.md` or `package.json`, are not. List those, and any other file the agent should not change, in `protected_files`.
* Relative paths in a config file (`allowed_paths`, `audit_log`, `protected_files`, preset `allowed_paths`) are resolved against the config file's folder. `--allow` and built-in defaults stay relative to the working directory. Check the effective roots with `moat check --config <file>`.

**Starting the server**
* `npx` and `uvx` read settings such as `.npmrc` and packages from the folder they start in, before moat checks anything. In a project you did not write, and in any folder the agent can write to, prefer a server that is installed globally, or start in another folder. moat asks before writes to these settings and to `node_modules`.
* On Linux and macOS moat starts the server in a session of its own, without a terminal, and ends all processes of that session's group when it ends (Windows uses a Job Object). A process that leaves the group, or a server that ignores the end of its input after moat itself was killed with SIGKILL, can keep running.

**Environment**
* By default (`scrub_env = true`) the server does not get credential variables (`TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `SECRET_KEY`, `PASS`, `PASSWD`, `PASSPHRASE`, `APIKEY`, `SECRETS`, `CREDENTIALS`, `PGPASSWORD`, `MYSQL_PWD`, `PGPASSFILE`, `AWS_ACCESS_KEY_ID`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `GOOGLE_APPLICATION_CREDENTIALS`, `KUBECONFIG`, `DOCKER_AUTH_CONFIG`, or names ending in `_KEY` (not `PUBLIC_KEY`), `_APIKEY`, `_AUTH`, `_PASSPHRASE`, `_TOKEN`, `_PASSWORD`, `_PASS`, `_PWD`, `_PASSWD`, `_CREDENTIALS`, `_PAT`, `_TOKEN_FILE`, `_PASSWORD_FILE`, `_API_KEY_FILE`, or containing `_SECRET`), `MOAT_*`, git redirect/config/exec variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_CONFIG_*`, `GIT_SSH*`, `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, `GIT_PAGER`, `GIT_EDITOR`, `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS`, `GIT_PROXY_COMMAND`, `GIT_SSL_NO_VERIFY`), or common runtime/shell injection variables (`LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `BASH_ENV`, `ENV`, `ZDOTDIR`, `BASH_FUNC_*`, `RUSTC_WRAPPER`). `MOAT_AUDIT_KEY` is never passed even when `scrub_env = false`. Other names are passed on, for example `DATABASE_URL`. If a server needs one of the removed variables, list it in `pass_env`; `clear_env = true` removes everything except a small base set.

**Platforms and presets**
* Unix tests cover symlinks and hardlinks. Windows tests cover directory junctions, NT namespace paths and hardlinks. The ConPTY check exercises approval input and Ctrl+C cleanup of the wrapped process tree.
* The PostgreSQL preset requires approval for the generic `query` tool exposed by `@modelcontextprotocol/server-postgres`, including `SELECT`.
* The Playwright preset allows navigation and snapshots without a filename. Evaluation, uploads, downloads, screenshots and snapshots with a filename require approval. The pinned Playwright server does not expose a download tool, but if a page starts a download during navigation, it saves the file in its output folder without a prompt.

**Supply chain**
* Release archives and `SHA256SUMS` carry a GitHub build provenance attestation (`gh attestation verify <file> --repo gencay-e/mcp-moat`). There is no separate signature.
* CI checks the dependencies with `cargo deny` (`deny.toml`): RustSec advisories, yanked crates, licenses and crate sources.

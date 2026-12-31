# Security Model

`mcp-moat` (`moat`) is a policy-enforcing proxy between a Model Context Protocol (MCP) client and an MCP server over `stdio`. It inspects JSON-RPC 2.0 requests and responses to enforce directory jails, tool allowlists, command filters, output secret masking, and hash-chained audit logging.

See also [`SECURITY.md`](../SECURITY.md) for vulnerability reporting and known limitations, and [`threat-model.md`](threat-model.md) for the short version.

## Deployment Context

* Runs locally as a wrapper binary (`crates/mcp-moat-cli/src/main.rs`) launched by an MCP host (such as Claude Desktop, Cursor, or a CLI orchestrator) in front of a child MCP server process (`crates/mcp-moat-proxy/src/engine`).
* Does **not** sandbox the wrapped MCP server process: the child server runs under the operator's OS user account. `mcp-moat` mediates only the MCP JSON-RPC protocol stream and operator terminal prompts (`crates/mcp-moat-tty/src/console.rs`).

## Trust Boundaries and Inputs

### Untrusted Inputs

1. **MCP Client JSON-RPC Stream (`stdin` in `crates/mcp-moat-proxy/src/engine`):**
   * The MCP client (an LLM agent that may be confused or prompt-injected by untrusted files/web content) sends `tools/call`, `resources/read`, and other JSON-RPC messages. Tool names, file path arguments, URI parameters, and shell command strings are untrusted.
2. **Upstream MCP Server JSON-RPC Stream (`stdout` of child process in `crates/mcp-moat-proxy/src/engine`):**
   * Server responses (`tools/call` results, `resources/read` contents, `tools/list` schemas, and error payloads) are untrusted and may contain secrets from the local environment or prompt-injection payloads.

### Trusted Inputs

* **Operator CLI flags and policy file** (`moat.toml` loaded in `crates/mcp-moat-core/src/policy`, CLI flags in `crates/mcp-moat-cli/src/main.rs`).
* **Operator interactive terminal responses** read directly from `/dev/tty` or `CONIN$` (`crates/mcp-moat-tty/src/console.rs`).
* **Local filesystem metadata** queried by `crates/mcp-moat-core/src/policy` during path canonicalization.

## Security Invariants

1. **Path Jail Enforcement (`crates/mcp-moat-core/src/policy`):**
   * The path jail is checked first. Every path argument and `file://` URI inspected by `PolicyEngine` must resolve inside one of the canonicalized `allowed_paths` after symlink resolution, percent-decoding, Unicode normalization, and rejection of `..` traversal (also percent-encoded), UNC/NT namespace paths (`\\`, `//`, `\\?\`), Windows reserved device names (`CON`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and DOS 8.3 short-name segments (`~1`). Existing path components, including ancestors, are checked for hardlinks on Unix and Windows. One invalid or outside path blocks the whole call, whatever the tool name, allow lists, read-only setting, or other arguments. Windows junction and NT namespace regression tests pass; the real symlink test is still open after privilege error 1314. The native Ubuntu/WSL workspace matrix passed (298 tests), including Unix link checks; Clippy and formatting passed. Native macOS acceptance remains open.
   * Only local paths and `file://` URIs are filesystem paths. An `http://` or `https://` URL in a URL argument (`url`, `uri`, `href`, `*_url`) is not a path and is not jail-checked; a tool that fetches URLs still has to be authorized (listed or enabled by a preset). The same URL in a path argument (`path`, `file`, ...) is rejected. A `file://` URL or a bare path in a URL argument is jail-checked.
   * Writes or edits targeting `moat.toml`, `fence.toml`, the `--config` file or an entry of `protected_files`, and to `.env`, `.git`, `.ssh`, `.vscode`, `.github`, `.husky`, `.envrc` and the settings of MCP clients and agents (`.mcp.json`, `.claude`, `.cursor`, `.windsurf`, `.codex`, `.gemini` and others) require operator approval, even inside an allowed directory, and are denied under `--no-prompt`.
2. **Default-Deny for Unknown Tools and Unverified File Tools (`crates/mcp-moat-core/src/policy`):**
   * Order of checks. The first match wins:

     | # | Check | Result |
     |---|---|---|
     | 1 | tool is in `hidden_tools`, or `arguments` is not a JSON object | Block |
     | 2 | any path-like argument is invalid, outside the jail or names a file in `blocked_files` | Block |
     | 2a | git tool and its repository is a git directory not named `.git`, escapes via a `.git` symlink/junction or `gitdir:`/`commondir` pointer, does not exist, or has no repository path when `cwd` is outside `allowed_paths` | Block |
     | 3 | file tool (by name) without any path argument, and not in `non_file_tools` | Block |
     | 4 | modifying tool and `read_only` | Block |
     | 4a | modifying tool and an argument contains `[MCP-MOAT`, the start of the placeholder of a masked secret and of the note about cut output | Block |
     | 5 | tool is not authorized and does not modify | Block |
     | 6 | command argument matches `blocked_commands` or a blocked regex | Block |
     | 7 | any other command argument (metacharacters or not) | AskOperator |
     | 8 | modifying tool, and: a path is a protected file, a folder above the audit log or a `protected_files` entry, a file named `HEAD` or `commondir`, or beside a `HEAD` file (a git directory), a folder that has a `HEAD` file or a symlink in it (moving it), or `require_approval_on_write` is set (with or without a path), or the tool is not authorized | AskOperator |
     | 9 | none of the above | Allow |

     AskOperator is a denial under `--no-prompt` and when no terminal is available. Step 5 comes before step 7, so a `command` argument never turns an unknown, non-modifying tool into a prompt. Step 8 applies to every modifying tool, also one that takes no path (`create_entities`, `write_query`). The protected-file test needs a path; `require_approval_on_write` does not.
   * `prompts/get`: path arguments have to pass the jail, and a folder must not use a git directory with a name other than `.git` or outside `allowed_paths`. Command arguments (checked recursively, excluding plain-text `code`/`line` fields) are blocked, because a server could run them and prompts have no approval. `completion/complete` is validated fail-closed (`ref.uri`, `context.arguments`, and `argument` are checked independently without overwriting; malformed requests return `-32602`). Duplicate JSON object keys at any nesting depth are rejected (`-32600`). Otherwise `-32001`.
   * Method allowlist. Before any of these checks, the proxy forwards only the standard MCP client-to-server methods: `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete`, `logging/setLevel`, and the notifications `notifications/initialized`, `notifications/cancelled`, `notifications/progress` and `notifications/roots/list_changed`. Replies to server requests (no `method`, for example `roots/list`, `sampling/createMessage`, elicitation) are forwarded. Any other method is not forwarded: a request gets `-32601` ("Method '...' is not allowed by mcp-moat policy"), a notification is dropped, and both are audited as blocked. `allowed_methods` in `moat.toml` adds exact method names for server extensions. Under `--monitor` the method is forwarded and the category is logged.
   * Audit failure. If the audit log cannot be written, nothing further is forwarded; each request with an id gets `-32603` ("Request not forwarded: the audit log could not be written"), notifications get no response.
   * Authorization (used in steps 5 and 8) comes only from: `always_allow_tools`, `custom_always_allow_tools` (presets fill these lists), or the exact name of a tool of `@modelcontextprotocol/server-filesystem` (`read_file`, `read_text_file`, `read_media_file`, `read_multiple_files`, `write_file`, `edit_file`, `append_file`, `copy_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `move_file`, `search_files`, `get_file_info`, `list_allowed_directories`). A modifying standard tool authorizes only when the call has a path (a `write_file` call without a path, exempted by `non_file_tools`, needs approval). The default `always_allow_tools` lists `list_directory`, `read_file`, `search_files` and `grep`. A name that only matches a generic pattern (`read_*`, `write_*`, `get_*`, `*_file`) or a look-alike (`rm`, `cat`, `shred`, `wipe`, `purge_dir`, `delete_file`) never authorizes a tool.
   * Classification is separate from authorization. `custom_modifying_tools` and the built-in name rules only classify a tool as modifying (read-only mode blocks it, it counts as a write). An unlisted modifying tool with its paths inside the jail, or without a path, needs operator approval (denied under `--no-prompt`), an unlisted tool that does not modify is blocked.
   * `ignore_path_keys` in `moat.toml` exempts argument keys from the path check for every tool (operator decision). Keys ignored by a preset apply only to the tools of that preset.
   * A command argument is never allowed automatically: for a tool that is authorized or modifying, a blocked command is blocked and any other command needs operator approval (denied under `--no-prompt`). Blocked rules and regexes are checked against command segments and recognized nested shell/process wrappers, including `sh`/`bash`/`zsh -c`, `cmd /c`, PowerShell `-c`, `env`, `nohup`, `nice`, `timeout`, and `xargs`. Variable expansion, aliases, unquoted `eval` payloads and arbitrary scripts are not fully parsed. A tool that is neither authorized nor modifying is blocked whatever its arguments are.
   * Any tool whose name matches file-access patterns and is not in `non_file_tools` must supply at least one valid path argument verified against the path jail, or be blocked. This includes calls with no arguments, empty arguments or `null`. `list_allowed_directories` is exempt. `non_file_tools` only removes the path requirement; paths that are present are always checked (for the pathless tools of the presets only under known argument names), and it never authorizes a tool.
   * `require_approval_on_write` makes every authorized modifying tool ask, also a listed pathless one such as `create_entities` in the `memory` preset.
   * Presets list their pathless tools in `non_file_tools`: `sqlite` (`read_query`, `list_tables`, `describe_table`, `show_schema`, `write_query`, `execute_query`, `create_table`, `drop_table`, `append_insight`), `memory` (`read_graph`, `search_nodes`, `open_nodes`, `create_entities`, `create_relations`, `delete_entities`, `delete_observations`, `delete_relations`, `add_observations`) and `fetch` (`fetch`, `http_get`, `web_search`, `read_url`). Without the preset, these names are unknown tools. Read tools of a preset are allowed, modifying tools of `sqlite` and `memory` need operator approval, modifying tools of `fetch` are blocked (the preset sets `read_only`), and `git_add`, `git_commit` and `git_create_branch` are allowed while `git_push`, `git_reset` and `git_merge` need operator approval.
3. **Out-of-Band Operator Prompting and Session Approval Scope (`crates/mcp-moat-tty/src/console.rs`, `crates/mcp-moat-proxy/src/engine`):**
   * Approval prompts must read from the controlling terminal (`/dev/tty` on Unix, `CONIN$` on Windows), never from `stdin` (which carries the agent's JSON-RPC stream). If the terminal cannot be opened or `--no-prompt` is active, any action requiring approval must fail closed (`Deny`). `--monitor` is the exception by design: it forwards everything and only logs.
   * With `require_approval_on_write`, persistent approval is bound to the tool and canonical target path set. It cannot authorize another tool with the same summary or another target; a pathless write receives no persistent approval. Shell approval remains bound to the exact command.
4. **DLP Secret Redaction on Upstream Responses (`crates/mcp-moat-core/src/dlp.rs`):**
   * Server responses and error messages forwarded to the client must pass through `DlpEngine`, replacing matched credential patterns with `[MCP-MOAT-REDACTED-SECRET]`.
   * `stderr` of the server is masked line by line, so a private key that spans several lines is not recognized there.
   * Log output (any `RUST_LOG` level) contains method names, ids, byte lengths, tool names and decisions, never request lines, arguments, responses, malformed input or the environment. The `--monitor` diagnostic on stderr names the tool (sanitized, length-capped) and a fixed category, never the block reason, path or URI of the request. Tested in `crates/mcp-moat-cli/tests/cli_test.rs` with `RUST_LOG=trace`, also with `--monitor`. The approval prompt and `moat audit` output replace control characters in request-derived text; the prompt may show the target path.
5. **Audit Log Hash-Chain Integrity (`crates/mcp-moat-core/src/audit.rs`):**
   * Each JSONL audit entry records `prev_hash` and a SHA-256 hash of its canonical fields. With `MOAT_AUDIT_KEY`, a domain-separated HMAC-SHA256 authenticates that hash. Verification with the key rejects unkeyed entries, and `--require-seal` requires a final `session_end` for every session. The wrapped server does not inherit the key.
6. **Child Environment Filtering (`crates/mcp-moat-core/src/child_env.rs`):**
   * `scrub_env` removes common credential-like variables by default; `pass_env` explicitly permits named variables; `clear_env` starts the child with a small base environment plus explicitly passed variables. `MOAT_AUDIT_KEY` is never passed to the wrapped server.

## In-Scope Vulnerability Classes

* **Path jail bypass** in `crates/mcp-moat-core/src/policy` allowing `tools/call` or `resources/read` to access paths outside `allowed_paths` or modify `moat.toml`.
* **Policy or approval bypass** in `crates/mcp-moat-proxy/src/engine` or `crates/mcp-moat-core/src/policy` allowing unapproved tools, write operations in `--read-only` mode, or blocked commands to execute without operator confirmation.
* **JSON-RPC framing / smuggling flaws** in `crates/mcp-moat-proxy/src/engine` or `crates/mcp-moat-core/src/protocol.rs` that forward uninspected tool calls to the child server.
* **Denial of Service / panic in proxy runtime** triggered by malformed JSON-RPC messages or oversized payloads (`unwrap()`/`expect()` on untrusted input in `crates/mcp-moat-core` or `crates/mcp-moat-proxy`).
* **Audit chain verification bypass** in `crates/mcp-moat-core/src/audit.rs` where tampered mid-session entries pass `moat audit verify`.

## Out of Scope / Non-Issues

* **Direct OS syscalls made by a malicious MCP server binary** that do not pass paths through MCP tool arguments (`mcp-moat` is a protocol proxy, not an OS kernel sandbox).
* **Filesystem TOCTOU races** between `mcp-moat`'s path check and the MCP server's subsequent `open()` syscall.
* **Command filter evasions** (variable expansion, aliases, arbitrary wrapper scripts) that still trigger the operator prompt (or are denied under `--no-prompt`), as documented in `SECURITY.md`.
* **Whole-file or whole-session deletion** without a checkpoint (`moat audit checkpoint`) stored outside the log's directory. Full-chain recomputation remains possible when no audit key is configured.

## Tests

The invariants above are tested in `crates/mcp-moat-core/tests/invariants.rs` (one section per invariant, a decision table for every preset, deterministic property checks: an outside path is always `Block`, an unauthorized tool is never `Allow`, and a decision matrix of 1840 cases over authorization, classification, path, command argument, `require_approval_on_write` and `read_only` that must equal the table above, written as an independent rule function in `crates/mcp-moat-core/tests/common/mod.rs`) and `crates/mcp-moat-proxy/tests/no_prompt.rs` (no approval is granted without a console; the same matrix runs through the proxy).

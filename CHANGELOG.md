# Changelog

## 0.8.1 (2026-12-31)

Security release. Everyone should update: 0.8.0 does not mask the installation tokens that GitHub Apps get since October 2026.

### Upgrade notes

* `--read-only` and `require_approval_on_write` cover more tools of `always_allow_tools`: a writing word anywhere in the name counts, as in `filesystem__write_file` or `fileDelete`. A tool that only reads but has such a name is blocked or asks as well.
* `scrub_env` removes more variables: names that end in `_KEY` (except `PUBLIC_KEY`), `_APIKEY`, `_AUTH` and `_PASSPHRASE`, and `PASS`, `PASSPHRASE`, `APIKEY`, `SECRETS` and `CREDENTIALS`. If a server needs one of them, list it in `pass_env`.
* Paths are checked under every argument name also for tools in `non_file_tools`. If an argument only looks like a path (`/Users/0/name`), list its name in `ignore_path_keys`.
* A call with more than 1,000 paths is blocked.
* Two presets whose names differ only in upper and lower case are a configuration error. Before, it was a matter of chance which one was used.

### Security

* **Masking:** New are the `ghs_<id>_<JWT>` tokens of GitHub Apps and longer GitHub tokens, more GitLab tokens, Slack `xoxc-` and `xoxd-` tokens and workflow and trigger addresses, Google `AQ.` keys, and `whsec_` secrets with `+` and `/`. Tokens that end with `-` are masked completely. Secrets written with `\u` escapes inside a text are found.
* **Approval:** The diff of a `write_file` call shows each change with three lines around it. In a long file, the change itself could be missing from the prompt.
* **Paths:** `non_file_tools` turned off the check of absolute paths, `~/` and `../` under argument names that moat does not know.
* **Audit log:** Tool and method names and short passwords in the summary of a call were written in plain text. Every field is now limited to 4 KB; before, one call could add up to 16 MB.
* **git:** With the git preset, `amend`, `noVerify` and `force` ask first. Links in `.git/config`, `.git/hooks` and `alternates` that lead outside are found.
* **Commands:** `rm -rf` with `//*`, `/./*` or `/**`, and with the program in `shell` and the rest in `args`, is blocked. Before, moat only asked.
* **Windows:** A pointer file in a repository could make moat contact a network path before it was rejected.
* **Load:** A list of very many paths, a diff of very different files or a message with many repeated parts could keep moat busy for minutes.

### Fixed

* With the git preset, `git_switch` and `git_restore` ask instead of being blocked as unknown tools.
* `max_output_bytes` also limits results that consist of many short fields.
* An error for an answer that cannot be read has the id of its call in more cases, so the client does not wait for its timeout.
* `moat audit checkpoint` replaces its file in one step, and `audit tail` and `audit query` read at most 16 MB per line.
* `codegen` stops at servers that send endless pages.
* `cargo binstall mcp-moat` installs the binaries of the GitHub release.

## 0.8.0 (2026-12-26)

Security release. Everyone should update, above all if you use moat with a git server. 0.7.1 was never released; its fixes are included here.

### Breaking

* A git tool without a repository path is blocked if moat was started outside `allowed_paths`.
* If only a folder inside a repository is allowed (`--allow repo/pkg`), git tools are blocked there. The same holds for a worktree or submodule without its main repository. git reads the settings and the history of the whole repository, so allow its folder.
* `git_branch` and `git_remote` run without approval only in a mode that reads (`list`, `show`, `get-url`, `status` and similar). With the git preset, `create` for a branch runs without approval like `git_create_branch`. Any other mode asks, and `--read-only` blocks all of them.
* `scrub_env = true` removes more variables: `GIT_*` variables that redirect git or run programs, variables that load code (`LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV` and similar), and more credentials (`AWS_ACCESS_KEY_ID`, `KUBECONFIG`, `*_PASS`, `*_CREDENTIALS` and others, see `SECURITY.md`). If a server needs one of them, list it in `pass_env`.
* On Linux and macOS the server has no terminal any more. A program that asks for a password at the terminal (`ssh`, `git`) fails instead. Use an agent or a credential helper.
* A message with the same JSON key twice in one object is rejected with `-32600`, and an incomplete `completion/complete` request with `-32602`.
* `max_output_bytes` counts for the whole result, no longer for each text block.
* `moat audit query --strict` also fails on damaged lines and on calls that monitor mode let through.

### Added

* `--no-config` for `check` and `explain`, `--hide-tool` and `--audit-log` for `explain`, and more than one `--preset` for `wrap`, `explain` and `codegen`.
* `moat init` writes all settings, among them `scrub_env`, `pass_env`, and `custom_path_keys`, and a commented example for `blocked_files`.

### Security

* **git:** An agent could read and commit files outside the allowed folder when git used a repository above it, when moat was started elsewhere, or when `.git` was a link or a file that points outside. `git_diff` compared any two files in a folder without a repository. Paths in `target`, `base_branch`, `ref1`, `repository` and nested arguments were not checked. `HEAD:.env` got around `blocked_files`. An option in any argument, such as `--output=<file>` for `git_diff`, could write a file; options that do not only read now ask first.
* **Prompts and completions:** `prompts/get` did not check `target` of git prompts, and `completion/complete` forwarded several forms without a check.
* **Folders:** Moving, copying or deleting a folder now asks if it holds `.git`, `.env` or agent settings, and is blocked if it holds an entry of `blocked_files`.
* **Protected files:** Writes to shell startup files, `.cargo`, `.kube`, `.docker`, `.gnupg`, `.netrc`, `.pypirc`, `.gitlab-ci.yml`, `.pre-commit-config.yaml` and similar files ask first.
* **Paths:** More argument names for a base folder are known (`root`, `dir`, `base_path`, `repo` and others). Paths in nested JSON text, in `sqlite:///` addresses and `file:` addresses in arguments such as `source_url` are checked. An empty path is blocked.
* **Commands:** `git clean -df`, `sh -c"..."`, `powershell/e`, `rm -rf /./`, joined lines and commands hidden with `^`, backticks, backslashes or lists got around `blocked_commands`.
* **Duplicate keys:** With the same key twice, moat checked the last value while a server could use the first.
* **Unreadable messages:** A message of the server that is no valid JSON (`1e400`, too many levels) or a batch passed without a check. It is withheld now, and the client gets an error if the message has a readable id (not for a batch). `NaN` and `Infinity`, which Python writes, become `null`.
* **Masking:** New are `Authorization: Basic`, Azure `AccountKey=`, Stripe `whsec_`, Google `ya29.`, Slack `xapp-` and webhook addresses, more GitLab tokens, TestPyPI tokens, Voyage AI keys that begin with `al-`, `_authToken=` in `.npmrc`, `privateKey`, and `PGPASSWORD=`, `TOKEN=` and `SECRET=` in upper case.
* **Output limits:** `max_output_bytes` and `hidden_tools` also work for `structuredContent` and for names written with `\u` escapes.
* **Approval:** "Allow always" for one `git_branch` or `git_remote` change no longer covers other changes. When the server reports a new tool list, earlier approvals are forgotten, and an answer to a prompt that was already open counts for that call only. An approval for `move_file` or `copy_file` no longer covers the opposite direction. A call that the client cancels is no longer run after a late "yes".
* **Audit log:** moat does not follow a symbolic link at the path of the log, and on Linux and macOS only the owner can read a new log. Requests of the server and new tool lists are recorded.

### Fixed

* `git_diff` with `HEAD~1` in `source`, `from` or `to` was blocked as a short file name.
* On Linux and macOS, processes that a launcher such as `npx` had started could keep running after moat. moat now ends them, also after Ctrl+C in `codegen` and when the terminal is closed.
* On Windows, a prompt could not be cancelled after a key had been pressed. The server no longer shares the console of moat, and relative folders in `PATH` are ignored.
* `moat audit checkpoint` does not write over a file that is no checkpoint, and `audit verify` reports fields that were added to a record.
* A call that repeats a program name thousands of times, or a result with thousands of masked keys, could keep moat busy for minutes.
* Large calls that wait for approval no longer use memory without limit.
* `--compact-schemas` keeps the hints in `annotations`, for example that a tool deletes something.
* `codegen` escapes backslashes and HTML in descriptions and removes control characters.

## 0.7.0 (2026-12-26)

Security release. Everyone should update, above all if you work with cloned projects or approve calls at the prompt.

### Breaking

* `wrap` and `codegen` no longer load `./moat.toml` by themselves. If the file is there, give `--config moat.toml` to use it or `--no-config` to ignore it; without either, moat does not start.

### Security

* A cloned project could turn moat off with its own `moat.toml` (`monitor_mode = true`), because `wrap` loaded it from the current directory. moat now also prints the policy file in use and a warning in monitor mode.
* The prompt for a protected file shows the whole call. It showed only the path and a diff made from the argument `content`, which `edit_file` ignores: an agent could show a harmless diff and write something else. The diff is now shown for `write_file` only, and the prompt says when it cannot be made.
* What was typed before a prompt appears no longer answers it. A second `y` could approve the next call unseen.
* The prompt replaces invisible and direction-changing characters, and shortens long calls in the middle with a visible note.
* Output of the server no longer reaches the terminal while a prompt is open, and it has no colors or control characters. A server that logs text of the agent, such as an SQL error, could cover the prompt with an invented one.
* An extra `cwd` or `repo_path` in a call made moat check another file than the server opened. server-filesystem ignores such an argument, so `move_file {"source": ".moat", "cwd": "sub"}` moved the audit log away without a question. A relative path is now also checked as it is written. If moat does not start inside an allowed folder, a tool that does use `cwd` therefore needs absolute paths.
* Commands in `argv`, `commands`, `cmdString`, `executable` and in every argument that ends in `command` or `cmd` are recognized. mcp-server-commands 0.8 uses `argv`, so `blocked_commands` did not see them, and with the tool in `always_allow_tools` they ran without a question.
* Every command of a call is checked, also in lists and objects (`"commands": [["ls"], ["rm", "-rf", "/"]]`). `blocked_commands` saw only the first one, and a command inside another list or object was forwarded without a prompt.
* An empty command asks as well, and `shell` next to a command is checked. desktop-commander starts the program in `shell` even if `command` is empty.
* The settings of more agents are protected: Crush, Aider, Amazon Q, Cline rules and hooks, Trae, Junie, Factory, Amp and Augment.
* Protected and blocked names are recognized in the other spellings that macOS takes for the same file (`.mcp.jſon`, `.gitconﬁg`).
* If a client starts moat in the background of the terminal, a call that needs approval is denied. moat was stopped by the system there and no longer answered.
* A tool in `always_allow_tools` whose name does not say whether it reads or writes, such as `insert_contents`, asks before it touches a protected file.
* `dst` counts as a path argument.
* An argument name with the letter `ſ` (`ſource`) counts like the one with `s`. Servers written in Go read both as the same argument, so a path could get around the allowed folders.
* Messages with a key such as `Method` or `Arguments` are rejected. Older Go servers do not distinguish upper and lower case and saw another call than the one that was checked.
* Half an emoji in the output of a server, which JavaScript writes when it cuts a text, no longer turns off a part of the masking.
* Unknown arguments of `grep` are checked for paths.
* moat finds paths in more places of tools that you allow yourself: in the names of an object (`"files": {"/etc/x": ...}`), with a line break before `/../`, and with a space at the end of the name, which can be a link to another file.
* Git tools: a second argument for the repository and a variable in its name (`$HOME/x`, which older versions of mcp-server-git replace) got around the check of the repository.
* `completion/complete` is checked like the prompt or resource it belongs to. Names of files in a folder outside could be listed.
* A path behind `http://` (`http://x/../../../file`), which some servers join with a folder, is checked in tools that you allow yourself. So are the arguments of your own tools with the names `fetch`, `query` and `http_get`.
* Passwords in escaped quotes are masked, for example in notebook files, and so is `os.environ["DB_PASSWORD"] = "..."`.
* `prompts/get` with a command argument is blocked. Versions of mcp-server-commands before 0.7 ran it, past every rule.
* Windows: moat looked up a network path (`\\server\share\x`) in a text argument or in an argument it does not know before it rejected or ignored it. That lookup alone connects to the server and can send the login of the user.
* A protected name counts also if it is a link: writing `.env` was allowed without approval if `.env` was a link to a file with another name.
* moat checks JSON text in an argument (`"request": "{\"path\": ...}"`) like the object itself. The official Python SDK turns such text into the object, so its path and command got around every rule.
* A carriage return between two parts of a message no longer hides a second message. Python servers read it as a new line, so a client that controls the raw bytes could send calls that were not checked or logged. Clients that use a JSON library do not produce such messages.
* Compare names as server-filesystem does: another Unicode space (`my\u00a0notes.md`) or a decomposed accent named the same file for the server, but a new file for moat. That got around `blocked_files`, `protected_files` and the protection of the audit log for names with a space or an accent. A cloned project could also contain a symlink with such a name to `.git/config` or `.mcp.json`, which an agent then changed without approval.
* `resources/read` rejects a `file://` address with `?`, `#`, `\` or a control character. A server drops these, so `.env?x` got around `blocked_files` and, if the server may see more than moat allows, around `--allow`.
* `git_add` with the file list as text (`"[\".env\"]"`) got around `blocked_files`.
* Writes to `.npmrc`, `uv.toml`, `node_modules` and similar ask first. `npx` and `uvx` read them at the next start and could run other code outside of moat.
* The prompt names the files first, repeats the action directly above the question and shortens long diffs. Padding could push the real action out of view and show an invented one.
* "Always" for a protected file covers only the identical call, no longer every later write to that file. Exception as before: with `require_approval_on_write` it covers the tool and the file.
* With `require_approval_on_write`, "always" for a write without a file, such as an SQL statement, no longer covers later calls. The agent could add a path that the server ignores, and the approval was bound to that path.
* The server no longer gets the variables `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `SECRET_KEY`, `PGPASSWORD` and names ending in `_PAT`. If it needs one, list it in `pass_env`.
* moat rejects entries that never match and so left a gap: `*` in `protected_files`, and tool names with `*` or blanks around them.
* `blocked_files` finds names that contain a percent code such as `a%20b.txt`.

### Fixed

* moat stopped without an answer when a file, a call or the stderr of the server held a password that starts with or contains a character such as `ü` (`password=müller99`).
* Images and other Base64 data are no longer damaged. The rule for AWS secret keys matched by chance inside the data (about one in seven images of 1 MB) and masked 40 characters. It also masked long paths below `node_modules/@aws-sdk`.
* Tools of GitHub, GitLab and Gitea servers (`github_get_file_contents`) are no longer taken for local git tools and blocked.
* A byte that is not UTF-8, for example an umlaut in the stderr of a Windows program, no longer ends the session or blocks the server. A stderr line over 16 MB does not either.
* `--max-output-bytes` also cuts `structuredContent`, which holds the same text again.
* `--max-output-bytes` also cuts the text of embedded resources.
* A client that reads slowly gets the whole last answer when the server ends. moat cut it after half a second and still ended with code 0.
* Clients that use protocol version 2026-07-28 (Python SDK 2, TypeScript client 2) see why a call was blocked. They reported an invalid answer.
* Code of more than about 250 words in a command argument goes to the prompt. It was blocked as a destructive command.
* Ordinary code such as `password = req.body.password`, and names such as `sk-toggleable__label-arrow`, are no longer masked.
* `if password:` no longer masks the start of the next line.
* If an answer is longer than 16 MB, the error has the id of the call. The client waited for the answer until its timeout.
* Enter answers the prompt also in a terminal that a full-screen client has switched to raw mode.
* The prompt no longer hangs if the file to write is a named pipe.
* The prompt shows no diff if a `write_file` call names more than one path. It could show a file that the server does not write.
* `moat check` accepts an `audit_log` in a folder that does not exist yet; `wrap` creates it. `moat audit tail` skips blank lines.
* Find passwords in connection strings when the server escapes slashes (`:\/\/`).
* Paging tokens such as `nextPageToken` (also `NEXT_TOKEN=`, `PAGE_TOKEN=`, `SYNC_TOKEN=`), token counts and lists named `keys` are no longer masked. An agent could not fetch the second page of a result.
* The playwright preset no longer takes the page element in `target` for a file, which blocked clicks, and knows the tools `browser_find`, `browser_console_messages`, `browser_network_requests`, `browser_hover`, `browser_handle_dialog`, `browser_resize`, `browser_close` and `browser_run_code_unsafe` of current versions. Tools that write their result to a file ask first.
* `moat explain` and `moat check` say when `monitor_mode` in the config turns blocking off. `explain` reported such calls as blocked.
* After a full disk or a crash, the next session starts on a new line of the audit log. It continued the half-written record, and `moat audit verify` reported tampering for good.
* Removed three unused dependencies.
* At most 256 calls wait for approval at a time. More stopped all other traffic.
* Block a write that contains `[MCP-MOAT`, the start of the placeholder `[MCP-MOAT-REDACTED-SECRET]` and of the note about cut output. An agent that read a file with a masked secret and wrote the whole file back replaced the secret by the placeholder.
* The git preset allows the read tools `git_diff_summary` and `git_remote` of current mcp-server-git versions.
* With the memory preset, `delete_observations` asks for approval like the other delete tools. It was always blocked.
* `blocked_files` rejects entries with `?`, which never matched. Only `*` is a wildcard.
* `moat audit query | head` and other closed pipes no longer end in a panic message.

## 0.6.0 (2026-12-23)

Security release. Update if you use mcp-moat with a git server or let an agent write files.

### Added

* `blocked_files` in `moat.toml`: names of files and folders that no call may read or change, for example `[".env", "*.pem"]`. Off by default.

### Upgrade notes

* Writes to the settings of MCP clients and agents now ask the operator, and are denied with `--no-prompt`.
* `git_checkout` now needs approval and is denied with `--no-prompt`. To allow it, add it to `always_allow_tools`.
* A tool that you allow yourself can now be blocked for a path outside the allowed folders under an argument name that moat did not check before. If such an argument is not a path, add its name to `ignore_path_keys`.

### Security

* A folder in `protected_files` protects everything in it.
* Protect the settings of MCP clients and coding agents (`.mcp.json`, `.claude`, `.cursor`, `.windsurf`, `.codex`, `.gemini` and others), `.husky`, `.githooks`, `.envrc`, `.idea` and `.devcontainer` against writing. An agent could register an MCP server or a hook there that runs outside of moat.
* Check values that are clearly a path (absolute, `..`, `~/`, `file://`) under unknown argument names for tools that are not part of a built-in preset. In arguments that usually hold text, such as `content` or `query`, only the absolute path of an existing file counts. Before, `{"document": "/etc/passwd"}` passed for a tool in `custom_always_allow_tools`.
* Reject absolute paths with leading spaces or percent-encoding (`" /etc/passwd"`, `%2fetc%2fpasswd`). They were checked as relative names inside the jail.
* An agent that could write files and use git could build a repository in the allowed folder whose `config` runs a command, or that reads objects of a repository outside the folder. Writes that could create or change a git directory with a name other than `.git` now need approval, and git tools do not use such a directory.
* Check the path arguments of `prompts/get`. The prompt `git_commit_message` of the git server returned staged changes of a repository outside the allowed folders.
* The git preset asks before `git_checkout`. A branch can contain a `moat.toml`, `.mcp.json` or `.claude` that replaces yours.
* Renaming or moving a folder above the audit log, the `--config` file or an entry of `protected_files` needs approval. The file could be changed under the new path and moved back.
* Mask a PEM private key of which only the beginning or end was read (`head`, `tail`), known tokens behind an escaped line break (notebooks, database output), passwords in connection strings, and assignments ending in `_PASS` or `_PWD`.

### Fixed

* With the git preset, `git_add`, `git_commit` and `git_create_branch` work without a prompt when the allowed folder is the repository itself.
* Common code such as `password: Optional[str]`, `password=password` or `api_key = os.environ[...]` is no longer masked. An agent that read and wrote such a file put the placeholder into it.
* A server line over 16 MB no longer ends the session.
* The denial under `--no-prompt` names all possible reasons, and the prompt says that `[a]llow always` lasts for the session.

### Documentation

* SECURITY.md states that reading protected files is allowed, that `fetch` reaches local addresses and that SQL is not parsed. The README explains `custom_path_keys`.

## 0.5.1 (2026-12-22)

### Upgrade notes

* Security release. If you use a built-in preset together with a config file, update: settings such as `require_approval_on_write = true` and `read_only = true` now take effect, so calls that ran before can ask for approval or be blocked.

### Security

* Built-in presets no longer override stricter settings from the config file. `--preset filesystem` replaced `allowed_paths` with the working directory and turned `require_approval_on_write` off; `filesystem`, `git`, `sqlite`, `memory` and `postgres` turned `read_only` off. With the documented GUI client setup and a client started from `/`, every path was inside the jail.
* Reject paths that start with `~`. They were checked as a relative name inside the jail, but servers such as `@modelcontextprotocol/server-filesystem` expand them to the home directory.

## 0.5.0 (2026-12-03)

### Breaking / upgrade notes

* Building from source (including `cargo install`) now requires Rust 1.88 or newer (`rust-version = "1.88"`).
* Configuration loading now enables `#[serde(deny_unknown_fields)]` on `PolicyConfig` and `PresetConfig`. Existing `moat.toml` files with misspelled or unknown keys fail on `moat check`, `moat wrap`, and `moat codegen` with exit code `1`.
* `moat audit verify` on an empty or whitespace-only audit log now fails closed with `FAILED (EMPTY LOG)` and exit code `1` instead of `PASSED`. Unsealed sessions checked with `--require-seal` report `FAILED (SEAL MISSING)`.
* Relative paths in a config file (`allowed_paths`, `audit_log`, `protected_files` and `allowed_paths` of `[presets.<name>]`) are now resolved against the config file's folder instead of the working directory. `--allow` and built-in defaults keep using the working directory. A config used from another folder now guards the folder next to it; run `moat check --config <file>` to see the effective roots.
* `mcp-moat-core`: `VerificationReport` has a `status` field and `AuditVerificationStatus` is `#[non_exhaustive]` with the new `KeyRequired` and `Incomplete` states; `AuditEvent` has a `hash_algorithm` field. Struct literals and exhaustive matches need updating. Logs written by 0.4.x still verify.

### Added

* Support MCP `2026-07-28`: the proxy forwards `server/discover` and stateless requests that carry their protocol version in `params._meta`, with the usual policy, DLP and token checks. Live `moat codegen` probes with `server/discover`, lists tools statelessly when the server supports `2026-07-28`, picks the newest common version from `UnsupportedProtocolVersionError` (`-32022`) data, and falls back to the `initialize` handshake (`2025-11-25` down to `2024-11-05`) for legacy servers that answer with any other error or not at all.
* Add `scripts/conformance_diff.py`: runs the official MCP conformance suite (`@modelcontextprotocol/conformance` 0.2.0-alpha.12, spec `2025-11-25`) against the suite's reference server over stdio, directly, through `moat wrap --monitor` and through an active policy, and requires identical results except for audited policy blocks.
* Add `schemas/moat.schema.json`, a JSON Schema for `moat.toml` validated against `PolicyConfig`.
* Audit records name their `hash_algorithm` (`hmac-sha256` or `sha256`). `moat audit verify` reports `FAILED (KEY REQUIRED)` for a keyed log checked without `MOAT_AUDIT_KEY`, and `FAILED (INCOMPLETE)` when only the last record is cut off.
* `moat audit checkpoint <log> [-o <file>]` writes an HMAC-signed checkpoint; `moat audit verify <log> --checkpoint <file>` reports `TAMPER DETECTED` when the log was deleted, emptied, cut back before the checkpoint, or replaced.
* `moat explain [--config] [--preset] [--allow] [--read-only] [--require-approval] [--monitor] [--json] (--tool <name> [--args <json>] | --resource <uri>)` prints the decision for one call, the rule that made it, the checked paths and commands, and the config source. It uses the same evaluation as `wrap` (`PolicyEngine::explain_tool_call`, `explain_resource_read`).
* Release archives and `SHA256SUMS` now include GitHub build provenance attestations.

### Fixed

* Stop masking MCP `progressToken` values as secrets in server output; the redaction broke progress notifications for clients. Real secret formats inside the value are still masked. Found by the conformance differential run.
* Follow `tools/list` `nextCursor` pagination in live `moat codegen` with cycle and page-limit guards, warn when `--from-json` input contains `nextCursor`, and send the package version in `clientInfo.version`.
* Handle late `server/discover` legacy responses after the probe timeout in live `moat codegen`: accept a successful initial `initialize` reply and retry with the advertised legacy version only if the first handshake fails.
* Fix `moat codegen` identifier escaping and order-independent collision resolution across Python keywords, TypeScript property keys, and normalized tool or parameter names.
* Fix TypeScript array-of-union parenthesizing, TypeScript index signatures, mixed JSON Schema `enum` literals, `additionalProperties` / `minProperties` object maps, Python docstring quote escaping, Python builtin type name shadowing (`Any`, `Literal`, `list`, and other built-in types), and PEP 484 optional-vs-nullable distinction in generated stubs.
* Report `FAILED (TAMPER DETECTED)` instead of `EMPTY LOG` or `INCOMPLETE` when `moat audit verify --checkpoint` checks a checkpointed log that was emptied or cut back before the checkpoint.
* Protect uncreated relative `audit_log` and `protected_files` paths consistently, including `.` segments, Windows trailing dots and spaces, and case-insensitive paths on Windows and macOS.
* Compute UTF-8 truncation dropped-byte counts from the preserved prefix in `--max-output-bytes`.
* Preserve `$id` targets in `--compact-schemas` when `$ref` is present and recurse into `$defs`, `definitions`, and `additionalProperties`.
* Keep `$schema` in `--compact-schemas` unless it names the default Draft 2020-12; Draft-07, Draft 2019-09 and other dialects change how a schema is read.
* Python stubs from `moat codegen` add a `# MCP param: <python name> -> <wire name>` comment for every parameter whose name had to change (`class` -> `class_`, `file-name` -> `file_name_2`).
* Prepend explanatory comment lines to files generated by `moat init`.

## 0.4.0 (2026-11-19)

### Added

* Authenticate audit entries with HMAC-SHA256 using `MOAT_AUDIT_KEY`. The proxy seals completed sessions, and `moat audit verify --require-seal` rejects unsealed sessions.
* Scrub sensitive variables from the wrapped server's environment by default. Configure filtering with `scrub_env`, `pass_env` and `clear_env`. The wrapped server never receives the audit key.
* Add PostgreSQL and Playwright presets. Generic SQL queries and browser actions that execute code or handle local files require approval.
* Exercise eight real MCP servers, including PostgreSQL in Docker and Playwright with a local browser.

### Changed

* Check new paths against their deepest existing ancestor and reject hardlinked file components on Unix and Windows.
* Apply blocked command rules to nested shell and process wrappers and to chained commands.
* Bind session-wide write approvals to the tool and canonical target paths when write approval is required. Pathless writes can only be approved one call at a time.
* Clean up wrapped Windows process trees on Ctrl+C and test terminal approval through ConPTY.
* Update the TOML configuration dependency to 1.x.

## 0.3.1 (2026-11-15)

### Fixed

* Windows `wrap` and `codegen` resolve commands through `PATH` and `PATHEXT`, including `.cmd` and `.bat` launchers such as `npx.cmd`. Arguments are passed through Rust's standard process API, including its batch-file escaping.
* Secret-redaction tests report the failing case without printing secret values or captured log content.
* The MIT license heading no longer has a Markdown prefix.

### Maintenance

* All four crates use version 0.3.1.
* Update pinned GitHub Actions for checkout, toolchain setup, artifacts, releases and CodeQL. Cargo dependencies remain on their current compatible versions; larger upgrades need a separate migration review.

## 0.3.0 (2026-11-13)

### Behavior changes (breaking: calls that 0.2.x allowed can now be blocked or need approval)

* **The path jail is checked first.** All path arguments are extracted and checked before commands, approval, presets or allow lists are looked at. 0.2.x asked the operator for a call such as `write_file {"path": "/etc/passwd", "command": "echo hi"}`; it is now blocked. A path outside the jail is a block for every tool name and every other argument. A relative `cwd` or an absolute `cwd` outside the jail is now checked as a path as well.
* **A tool is only allowed by a list, a preset or its exact standard name.** A name that matches a file pattern (`read_*`, `write_*`, `get_*`, `*_file`) is no longer allowed because its path is inside the jail. An unlisted tool that modifies needs operator approval (denied with `--no-prompt`), any other unlisted tool is blocked. To keep using such a tool, add it to `always_allow_tools` or `custom_always_allow_tools`.
* **`custom_modifying_tools` only classifies.** In 0.2.x a tool in this list with a path in the jail was allowed. Now `--read-only` blocks it and it counts as a write, but it needs approval (or an entry in `always_allow_tools`) to run. This changes the built-in presets too:
  * `filesystem`: `delete_file` needs approval.
  * `git`: `git_add`, `git_commit`, `git_create_branch` and `git_checkout` are in the allow list and still run without a prompt. `git_push`, `git_reset` and `git_merge` now need approval.
  * `sqlite`: `write_query`, `execute_query`, `create_table` and `drop_table` need approval.
  * `memory`: `create_entities`, `create_relations`, `delete_entities`, `delete_relations` and `add_observations` need approval.
  To allow one of them without a prompt, list it in `always_allow_tools`.
* **The standard tool names are the exact tools of `@modelcontextprotocol/server-filesystem`** (`read_file`, `read_text_file`, `read_media_file`, `read_multiple_files`, `write_file`, `edit_file`, `append_file`, `copy_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `move_file`, `search_files`, `get_file_info`, `list_allowed_directories`). The match is exact. `rm`, `cp`, `mv`, `cat`, `shred`, `wipe`, `purge_dir`, `delete_file`, `create_file` and similar names are no longer allowed automatically (they are still treated as file tools, and the modifying ones as writes). Different case or `-` instead of `_` (`READ_FILE`, `read-file`) is no longer the standard name.
* **A file tool without a path is blocked** ("Path argument could not be verified for file tool"), also with no arguments, `{}` or `null`, unless it is listed in `non_file_tools`. Only `list_allowed_directories` is exempt. `list_tables`, `show_schema` and `read_graph` are no longer exempt by name; the `sqlite`, `memory` and `fetch` presets now set `non_file_tools` for their own tools (`read_query`, `describe_table`, `search_nodes`, `open_nodes`, `read_url` and the rest). A tool that is allowed by name but takes no path (`get-env`) needs `non_file_tools`. `non_file_tools` does not allow a tool.
* **`http://` and `https://` URLs are not paths.** A URL in `url`, `uri`, `href` or a `*_url` argument is not checked against the jail. In 0.2.x the `fetch` preset rejected `https://example.com/` as a path. `file://` URLs and bare paths in a URL argument are still jail-checked, and an `http(s)` URL in a path argument (`path`, `file`) is still rejected. The tool that fetches the URL must still be authorized.
* **`require_approval_on_write` applies to every modifying tool**, also one that takes no path (`create_entities`, `write_query`).
* **An unlisted tool that does not modify is blocked even with a `command` argument.** It was sent to the operator before. An unlisted modifying tool still asks.
* Percent-encoded traversal in plain paths (`%2e%2e/`, `..%2f`, double-encoded) is rejected.
* Preset `ignore_path_keys` apply only to the tools of that preset (git: `target`, `revision`, `branch_name` and similar; memory: `from`, `to`). Before, they were merged into the global list and disabled path checks for those keys on every tool. `ignore_path_keys` in `moat.toml` stays global, as an operator decision.
* **Unknown JSON-RPC methods are refused (breaking).** Until 0.2.x every method other than `tools/call` and `resources/read`/`subscribe` was forwarded. Now only the standard MCP client-to-server methods are forwarded (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete`, `logging/setLevel`, `notifications/initialized`, `notifications/cancelled`, `notifications/progress`, `notifications/roots/list_changed`), and replies to server requests. Any other request gets `-32601`, any other notification is dropped, and both are audited as blocked. If your server needs an extension method, add it to `allowed_methods` in `moat.toml`. `--monitor` still forwards and logs the category.
* **A failed audit write answers the client.** A request with an id that is not forwarded because the audit log could not be written now gets `-32603` ("Request not forwarded: the audit log could not be written") instead of no response. Notifications get none. `resources/read` and the generic forward path are now held back on audit failure like `tools/call`.
* **The `--monitor` diagnostic no longer prints the block reason.** It names the tool (control characters replaced, length-capped) and a fixed category such as "path outside allowed folder", "unknown tool", "blocked command" or "read-only", never the path or URI from the request. The approval prompt and `moat audit` output replace control characters in request-derived text.
* The block message for policy violations says "external MCP protocol policy proxy" instead of "OS-level security proxy". The path error says "allowed root" instead of "sandbox root". Some code comments no longer say "Zero-Trust firewall".

### Removed

* `moat sse-proxy`, `moat sse-bridge` and the `experimental-sse` feature. They were removed because their audit and secret-masking guarantees did not match the stdio proxy. They may return in a later release.

### Added

* `PresetConfig.non_file_tools`: a preset can list its pathless tools.
* `crates/mcp-moat-core/tests/invariants.rs`: one test section per invariant in `docs/security-model.md`, a decision table for every built-in preset and tool, a decision matrix over authorization, classification, path, command argument, `require_approval_on_write` and `read_only` (also run through the proxy without a console) that must equal an independent rule function, and deterministic property checks (fixed seed): a path outside the jail is always a block, and a tool that nothing authorizes is never allowed. `crates/mcp-moat-proxy/tests/no_prompt.rs` checks that nothing that needs approval is forwarded with `--no-prompt`.

### Logging

* Log output never contains request lines, arguments, server responses, malformed input or environment values, at any `RUST_LOG` level. `debug` logs method, id and byte length; the log lines for blocked calls no longer include the reason or the URI. A test runs `moat wrap` with `RUST_LOG=trace` and checks that test secrets do not appear.

### CI and scripts

* A release build fails if the tag (`vX.Y.Z`) does not match `workspace.package.version`.
* A release requires the `cargo audit` job to pass.
* The Intel macOS binary is executed on the ARM runner under Rosetta (`--version`). Before, its smoke test was skipped.
* The CI jobs run clippy and the tests once; there is no feature matrix any more.
* The real-server servers are pinned: `@modelcontextprotocol/server-filesystem@2.3.0`, `@modelcontextprotocol/server-everything@2.3.0`, `mcp-server-git==2026.11.11` (`scripts/real_server_check.py`, `scripts/demo.py`, CI).

### Documentation

* `SECURITY.md`: the supported version is the latest published release.
* `docs/security-model.md` and the README describe the order of checks, the authorization sources, classification versus authorization, pathless preset tools and URLs versus paths. The model document used the key name `allowed_dirs`; the key is `allowed_paths`.
* `moat.toml`: the header and the `read_only` comment no longer overstate what moat does.
* The README demo output comes from a real run of `scripts/demo.py`. The text calls the client a scripted MCP client.

## 0.2.3 (2026-11-12)

No change to how moat behaves.

* The README now states that audit write failures fail closed: the call is not forwarded.
* The crate pages on crates.io link the homepage and the documentation.
* Comments and output of the red-team script are in English only.

## 0.2.2 (2026-11-11)

* With `--no-prompt`, a call that needs approval was blocked with "Action was rejected by operator in prompt", although nobody was asked. The block message now says: "Approval required (protected file or unlisted tool), but --no-prompt is set, so the call was denied".
* If no terminal is available for the approval prompt (or it cannot be read), the block message now says so instead of blaming the operator.
* "Action was rejected by operator in prompt" is only used when the operator answered "no". The same three messages apply to the SSE proxy and bridge, including the JSON-RPC error for non-tool requests.
* The audit log is unchanged: all denied approvals are still recorded with the operator decision `Deny`.
* The README example for `moat audit verify` now shows the real output, including the `Path` line.
* The README has a short terminal recording of a real run (`scripts/demo.py`).

## 0.2.1 (2026-11-11)

No change to how moat behaves.

* The Linux binary is built on Ubuntu 22.04 and runs on systems with glibc 2.35 or newer. 0.2.0 needed glibc 2.39.
* The images and links in the README work on crates.io. They used paths that crates.io resolved against the wrong folder.
* CI checks the dependencies with `cargo audit`. Release notes are taken from this file.
* Test names and comments were cleaned up, and a test that depended on the order of other tests creates its own folder.
* The security model moved to `docs/security-model.md` and was corrected: `--config` and `protected_files` are protected, audit write errors stop the call.

## 0.2.0 (2026-11-11)

### Added
* `moat check` validates a configuration without starting a server: TOML syntax, `allowed_paths` (must exist and be directories), the audit log path and the `blocked_commands_regex` entries.
* `moat completion bash|zsh|fish|powershell` prints shell completions.
* Secret masking knows more formats: OpenAI `sk-proj-`, `sk-svcacct-` and `sk-admin-` keys, DeepSeek, Mistral and Cohere (with context), Perplexity, Voyage AI, AWS temporary session keys (`ASIA...`) and AWS secret access keys next to `aws` or `secret`.
* `dlp_base64_heuristic` in `moat.toml` (default `false`). When on, long Base64 and Base64url runs with upper case, lower case and digits are masked as possible secrets. It is off by default because it also masks image and audio data, file paths, lockfile hashes, long identifiers and public keys.
* `protected_files` in `moat.toml`. The file passed to `--config` is added automatically, so an agent cannot rewrite the policy that guards it.
* The crates are published on crates.io (`cargo install --locked mcp-moat`).

### Changed
* `blocked_commands` entries are tokenized before matching: whitespace is collapsed, path prefixes such as `/bin/rm` are reduced to the program name, combined short flags are compared as sets, and `sudo` is skipped. `rm  -rf /`, `rm -r -f /`, `/bin/rm -fr /` and `sudo rm -rf /` now match `rm -rf /`. `rm -rf /tmp/build` does not match and goes to the operator prompt.
* The UNC and NT path check also rejects `\GLOBAL??\`, `\GLOBALROOT\`, `\DosDevices\`, `\SystemRoot\`, `\BaseNamedObjects\`, `\ArcName\` and `\KernelObjects\`, and normalizes separators first.

### Fixed
* **Audit writes fail closed.** If the audit log cannot be created, opened, written or flushed, the action is not forwarded. Before, the error was logged and the call went through without an audit entry. The experimental SSE bridge stops forwarding events in the same case.
* Audit error messages no longer contain the session id.
* `moat check` no longer rejects a `--config` file or `protected_files` entry whose path has an 8.3-style segment, such as the Windows temp folder `C:\Users\RUNNER~1\...`. The 8.3 rule is meant for paths in tool calls.

## 0.1.0 (2026-11-07)

First release.

### Added
* `scripts/real_server_check.py` runs mcp-moat in front of three real MCP servers (`server-filesystem`, `mcp-server-git`, `server-everything`) and makes 56 checks: jail, traversal, symlinks, protected files, read-only mode, secret masking, audit chain. It runs in CI.
* Config options `non_file_tools` and `ignore_path_keys`.

### Changed
* License is MIT only. `LICENSE-APACHE` and `LICENSE-MIT` were removed; `LICENSE` stays.
* `sse-proxy` and `sse-bridge` are experimental and only built with `--features experimental-sse`.
* `FenceError` in `mcp-moat-core` is now `MoatError`.
* The crates are marked `publish = false`. Nothing is published to crates.io yet.
* `moat --version` now reads the version from `Cargo.toml`. The help text no longer promises protection it does not give.
* Release archives are built for Linux x86_64, macOS aarch64, macOS x86_64 and Windows x86_64 and come with `SHA256SUMS`.
* The README no longer lists unverified numbers or guarantees. Known limits are in `SECURITY.md`.

### Fixed
* **Secret masking missed ordinary `.env` lines.** The generic pattern only matched when the key name started at a word boundary, so `OPENAI_API_KEY=...`, `GITHUB_TOKEN=...`, `DB_PASSWORD=...`, `STRIPE_SECRET=...` and `x-api-key: ...` were passed through unmasked unless the value had a known prefix. Names with a prefix are matched now. The name stays, the value is masked. Found by running mcp-moat in front of the real filesystem MCP server.
* Secrets in JSON text were not masked when the key name was followed by a closing quote (`"OPENAI_API_KEY": "..."`), which is what an environment dump looks like. Quotes and spacing are kept now: `"OPENAI_API_KEY": "[MCP-MOAT-REDACTED-SECRET]"`.
* Relative paths next to `repo_path`, `cwd` and similar keys (`files: ["src/main.rs"]` of `git_add`) were checked against the working directory of mcp-moat and a legitimate call was blocked. They are joined with the base directory and then checked. Absolute paths and `..` are still blocked.
* The git preset treated revisions and branch names (`target: "HEAD~1"`) as paths. It knows the tools `git_add`, `git_create_branch`, `git_diff_staged` and `git_diff_unstaged` now.
* The 8.3 short name rule rejected every path with a `~`. It now rejects names of the form `PROGRA~1`, `RUNNER~1`, `MOAT~1.TOM` (up to six characters, a tilde, digits, an optional short extension). Names such as `iCloud~md~obsidian` and `report~final.docx` are accepted.
* Groq keys (`gsk_...`) were not masked.
* `directory_tree`, a read tool of the official filesystem server, was blocked as "unrecognized tool". It is now treated as a read tool and checked against the jail.
* SSE proxy: the upstream endpoint is always replaced by a proxy URL. Before, an absolute URL or a different query parameter name was passed to the client unchanged, so the client could post to the upstream server directly.
* SSE proxy: `data:` and `event:` lines without a space after the colon are handled.
* SSE proxy: `https://` URLs are rejected. They were accepted but sent without TLS.
* SSE proxy: `Access-Control-Allow-Origin: *` was removed. Requests with an `Origin` header, and on loopback binds requests with a non-loopback `Host` header, are rejected.
* Removed `unwrap()` / `expect()` calls that could panic in `PolicyEngine::new` and the proxy engine.
* Tests no longer write files into the source tree.
* Four tests that assumed Windows paths now run correctly on Linux and macOS.
* `cargo fmt` and `cargo clippy -D warnings` pass.

### Removed
* `install.sh` and `install.ps1` were removed. Download a release and check `SHA256SUMS`.

//! Tool classification: modifying, file and protected-target tools.
use super::*;

pub fn is_modifying_tool(tool_name: &str, custom_tools: &[String]) -> bool {
    let lower_raw = tool_name.to_lowercase();
    let lower = lower_raw.replace('-', "_");
    let standard = matches!(
        lower.as_str(),
        "write_file"
            | "edit_file"
            | "delete_file"
            | "remove_file"
            | "append_file"
            | "create_directory"
            | "create_dir"
            | "delete_directory"
            | "delete_dir"
            | "remove_directory"
            | "remove_dir"
            | "rmdir"
            | "mkdir"
            | "move_file"
            | "rename_file"
            | "copy_file"
            | "copy"
            | "cp"
            | "mv"
            | "rm"
            | "touch"
            | "touch_file"
            | "save_file"
            | "create_file"
            | "patch_file"
            | "overwrite_file"
            | "truncate_file"
            | "replace_file"
            | "unlink"
            | "unlink_file"
            | "erase"
            | "erase_file"
            | "wipe"
            | "wipe_file"
            | "shred"
            | "shred_file"
            | "truncate"
            | "overwrite"
            | "clean_dir"
            | "purge_dir"
            | "put_file"
            | "write_to_file"
            | "run_command"
            | "execute_command"
            | "exec_command"
            | "run_cmd"
            | "run_script"
            | "execute_script"
            | "run_code"
            | "system_exec"
            | "run_terminal_cmd"
            | "bash"
            | "sh"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "zsh"
            | "fish"
            | "wsl"
            | "nu"
            | "csh"
            | "tcsh"
            | "shell"
            | "terminal"
            | "eval"
            | "evaluate"
            | "delete_everything"
    ) || lower.starts_with("write_")
        || lower.starts_with("edit_")
        || lower.starts_with("create_")
        || lower.starts_with("delete_")
        || lower.starts_with("remove_")
        || lower.starts_with("modify_")
        || lower.starts_with("update_")
        || lower.starts_with("append_")
        || lower.starts_with("patch_")
        || lower.starts_with("copy_")
        || lower.starts_with("move_")
        || lower.starts_with("rename_")
        || lower.starts_with("touch_")
        || lower.starts_with("save_")
        || lower.starts_with("replace_")
        || lower.starts_with("put_")
        || lower.starts_with("erase_")
        || lower.starts_with("wipe_")
        || lower.starts_with("shred_")
        || lower.starts_with("unlink_")
        || lower.starts_with("truncate_")
        || lower.starts_with("overwrite_")
        || lower.starts_with("clean_")
        || lower.starts_with("purge_")
        || lower.starts_with("eval_")
        || lower.starts_with("run_")
        || lower.starts_with("exec_")
        || lower.starts_with("execute_")
        || lower.starts_with("system_")
        || lower.ends_with("_write")
        || lower.ends_with("_edit")
        || lower.ends_with("_create")
        || lower.ends_with("_delete")
        || lower.ends_with("_remove")
        || lower.ends_with("_modify")
        || lower.ends_with("_update")
        || lower.ends_with("_append")
        || lower.ends_with("_patch")
        || lower.ends_with("_copy")
        || lower.ends_with("_move")
        || lower.ends_with("_rename")
        || lower.ends_with("_touch")
        || lower.ends_with("_save")
        || lower.ends_with("_replace")
        || lower.ends_with("_erase")
        || lower.ends_with("_wipe")
        || lower.ends_with("_shred")
        || lower.ends_with("_unlink")
        || lower.ends_with("_truncate")
        || lower.ends_with("_overwrite")
        || lower.ends_with("_cmd")
        || lower.ends_with("_command")
        || lower.ends_with("_shell")
        || lower.ends_with("_terminal")
        || lower.ends_with("_script")
        || lower.ends_with("_eval")
        || lower_raw.starts_with("write")
        || lower_raw.starts_with("edit")
        || lower_raw.starts_with("create")
        || lower_raw.starts_with("delete")
        || lower_raw.starts_with("remove")
        || lower_raw.starts_with("modify")
        || lower_raw.starts_with("update")
        || lower_raw.starts_with("append")
        || lower_raw.starts_with("patch")
        || lower_raw.starts_with("copy")
        || lower_raw.starts_with("move")
        || lower_raw.starts_with("rename")
        || lower_raw.starts_with("truncate")
        || lower_raw.starts_with("touch")
        || lower_raw.starts_with("erase")
        || lower_raw.starts_with("wipe")
        || lower_raw.starts_with("shred")
        || lower_raw.starts_with("unlink")
        || lower_raw.starts_with("overwrite")
        || lower_raw.starts_with("save")
        || lower_raw.starts_with("replace")
        || lower_raw.starts_with("put")
        || lower_raw.starts_with("clean")
        || lower_raw.starts_with("purge")
        || lower_raw.starts_with("eval")
        || lower_raw.starts_with("exec")
        || lower_raw.starts_with("run")
        || lower_raw.starts_with("runcommand")
        || lower_raw.starts_with("executecommand");

    standard
        || custom_tools
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tool_name))
}

/// Settings of MCP clients and coding agents, and project files that run commands on their own.
/// Whoever can write them can register an MCP server or a hook that runs outside of moat.
const PROTECTED_AGENT_SETTINGS: &[&str] = &[
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "opencode.json",
    "opencode.jsonc",
    ".opencode",
    "cline_mcp_settings.json",
    ".qwen",
    ".copilot",
    ".claude.json",
    ".claude",
    ".cursor",
    ".cursorrules",
    ".windsurf",
    ".windsurfrules",
    ".codex",
    ".gemini",
    ".continue",
    ".roo",
    ".roorules",
    ".kiro",
    ".zed",
    ".crush.json",
    "crush.json",
    ".aider.conf.yml",
    ".amazonq",
    ".clinerules",
    ".trae",
    ".junie",
    ".factory",
    ".amp",
    ".augment",
    ".idea",
    ".devcontainer",
    ".devcontainer.json",
    ".husky",
    ".githooks",
    ".pre-commit-config.yaml",
    ".lefthook.yml",
    "lefthook.yml",
    ".gitlab-ci.yml",
    ".circleci",
    ".envrc",
    // Shell startup files, credentials, and build configs that execute commands.
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".profile",
    "config.fish",
    "microsoft.powershell_profile.ps1",
    ".cargo",
    ".kube",
    ".docker",
    ".gnupg",
    ".netrc",
    "_netrc",
    ".pypirc",
    // Read by `npx`, `uvx` and similar programs, which start MCP servers.
    ".npmrc",
    ".pnpmfile.cjs",
    ".yarnrc",
    ".yarnrc.yml",
    "pip.conf",
    "bunfig.toml",
    "uv.toml",
    "node_modules",
];

/// True if a tool name clearly creates a directory (not moves/deletes/renames one).
pub(super) fn is_dir_creation_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase().replace('-', "_");
    matches!(
        lower.as_str(),
        "create_directory" | "create_dir" | "mkdir" | "make_dir" | "make_directory"
    )
}

/// True if the name says that the tool moves, copies or deletes, so with a folder also all in it.
pub(super) fn takes_whole_folder(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    let mut spaced = String::new();
    let chars: Vec<char> = tool_name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|idx| chars[idx]);
        let next = chars.get(i + 1).copied();
        if c.is_uppercase()
            && prev.is_some_and(|p| {
                p.is_lowercase() || (p.is_uppercase() && next.is_some_and(char::is_lowercase))
            })
        {
            spaced.push(' ');
        }
        spaced.extend(c.to_lowercase());
    }
    let words_match = |wanted: &[&str]| {
        spaced
            .split(|c: char| !c.is_ascii_alphanumeric())
            .chain(lower.split(|c: char| !c.is_ascii_alphanumeric()))
            .any(|word| wanted.contains(&word))
    };
    [
        "move", "rename", "clean", "prune", "rmtree", "copy", "delete", "remove", "rmdir", "trash",
        "purge", "wipe", "erase", "unlink", "shred", "destroy", "archive", "compress", "zip",
        "upload", "transfer",
    ]
    .iter()
    .any(|word| lower.contains(word))
        || words_match(&["rm", "mv", "cp", "del", "tar", "sync", "rsync"])
}

const READ_WORDS: [&str; 32] = [
    "read",
    "get",
    "list",
    "ls",
    "search",
    "find",
    "view",
    "show",
    "cat",
    "head",
    "tail",
    "grep",
    "fetch",
    "open",
    "stat",
    "info",
    "tree",
    "diff",
    "status",
    "log",
    "query",
    "describe",
    "load",
    "check",
    "count",
    "analyze",
    "inspect",
    "validate",
    "parse",
    "summarize",
    "exists",
    "preview",
];
/// Words that only occur in the names of tools that write.
const WRITE_WORDS: [&str; 21] = [
    "write",
    "edit",
    "create",
    "delete",
    "remove",
    "modify",
    "update",
    "append",
    "rename",
    "replace",
    "autofix",
    "insert",
    "exec",
    "execute",
    "drop",
    "truncate",
    "wipe",
    "purge",
    "unlink",
    "overwrite",
    "erase",
];
/// Words that can also be a thing: `get_workflow_run`, `get_data_set`, `list_posts`.
const WRITE_OR_THING_WORDS: [&str; 24] = [
    "patch",
    "copy",
    "move",
    "save",
    "put",
    "set",
    "fix",
    "run",
    "eval",
    "install",
    "apply",
    "push",
    "clean",
    "touch",
    "trash",
    "add",
    "post",
    "send",
    "reply",
    "merge",
    "fork",
    "kill",
    "terminate",
    "upload",
];

/// The words of a name, split at signs and capital letters, and then only at signs.
fn name_words(tool_name: &str) -> Vec<String> {
    let mut spaced = String::new();
    for c in tool_name.chars() {
        if c.is_uppercase() {
            spaced.push(' ');
        }
        spaced.extend(c.to_lowercase());
    }
    spaced
        .split(|c: char| !c.is_alphanumeric())
        .chain(
            tool_name
                .to_lowercase()
                .split(|c: char| !c.is_alphanumeric()),
        )
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// True if the name says somewhere that the tool writes (`filesystem__write_file`, `fileDelete`).
pub(super) fn writes_by_name(tool_name: &str) -> bool {
    // Without the name of the server: `open_webui__delete_user`, `fs.writeFile`
    let own = tool_name
        .rsplit([':', '.', '/'])
        .next()
        .unwrap_or(tool_name);
    let own = own.rsplit("__").next().unwrap_or(own);
    let words = name_words(own);
    let is =
        |word: Option<&String>, list: &[&str]| word.is_some_and(|w| list.contains(&w.as_str()));
    if words
        .iter()
        .any(|word| WRITE_WORDS.contains(&word.as_str()))
    {
        return true;
    }
    let names_a_reading = ["get", "list", "info", "show", "view", "search", "read"];
    let reads = words.iter().any(|word| READ_WORDS.contains(&word.as_str()));
    words.iter().enumerate().any(|(i, word)| {
        WRITE_OR_THING_WORDS.contains(&word.as_str())
            && (!reads
                || (i == 0 && !is(words.last(), &names_a_reading))
                || (i > 0 && is(words.get(i - 1), &["or", "and"])))
    })
}

/// True if a word in the name says that the tool reads (`obsidian_get_file_contents`, `readMedia`)
/// without also naming a write action (`get_or_create`, `check_and_fix`).
pub(super) fn reads_by_name(tool_name: &str) -> bool {
    let words = name_words(tool_name);
    if words.iter().any(|word| {
        WRITE_WORDS.contains(&word.as_str()) || WRITE_OR_THING_WORDS.contains(&word.as_str())
    }) {
        return false;
    }
    words.iter().any(|word| READ_WORDS.contains(&word.as_str()))
}

pub(super) fn is_protected_system_file(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let decoded = percent_decode_repeatedly(&raw);
    let raw_check = |text: &str| -> bool {
        let normalized = text.replace('\\', "/");
        let segments: Vec<String> = normalized
            .split('/')
            .map(|seg| {
                folded(&spelling(seg))
                    .trim_start_matches(|c: char| c.is_whitespace() || c.is_control())
                    .trim_end_matches(|c: char| c.is_whitespace() || c == '.' || c.is_control())
                    .to_string()
            })
            .filter(|seg| !seg.is_empty())
            .collect();
        if segments
            .windows(2)
            .any(|pair| pair[0] == ".config" && matches!(pair[1].as_str(), "git" | "opencode"))
        {
            return true;
        }
        segments.iter().any(|seg| {
            let s = seg.as_str();
            s == ".git"
                || s == ".vscode"
                || s == ".github"
                || s == ".ssh"
                || s == ".aws"
                || s == "moat.toml"
                || s == "fence.toml"
                || s == ".gitmodules"
                || s == ".gitconfig"
                || s == "id_rsa"
                || s == "id_ed25519"
                || s == "id_ecdsa"
                || s == "authorized_keys"
                || s == "known_hosts"
                || s == ".env"
                || s.starts_with(".env.")
                || PROTECTED_AGENT_SETTINGS.contains(&s)
        })
    };
    raw_check(&raw) || (decoded != raw && raw_check(&decoded))
}

/// Exact tool names of `@modelcontextprotocol/server-filesystem` (2.3.0). A call to one of these with
/// a path inside the jail does not need to be listed in `always_allow_tools`. This is the only
/// automatic authorization by name. The match is exact (case and spelling); name patterns and
/// look-alike names (`rm`, `cat`, `shred`, `purge_dir`, `delete_file`) never authorize a tool.
pub(super) const STANDARD_FILESYSTEM_TOOLS: [&str; 16] = [
    "read_file",
    "read_text_file",
    "read_media_file",
    "read_multiple_files",
    "write_file",
    "edit_file",
    "create_directory",
    "list_directory",
    "list_directory_with_sizes",
    "directory_tree",
    "move_file",
    "copy_file",
    "append_file",
    "search_files",
    "get_file_info",
    "list_allowed_directories",
];

pub(super) fn is_standard_file_tool(tool_name: &str) -> bool {
    STANDARD_FILESYSTEM_TOOLS.contains(&tool_name)
}

/// Names of file tools that are known by name. This only classifies a tool as a file tool (a
/// path is required); it never authorizes it.
pub(super) fn is_known_file_tool_name(tool_name: &str) -> bool {
    let lower = tool_name.to_lowercase().replace('-', "_");
    is_standard_file_tool(&lower)
        || matches!(
            lower.as_str(),
            "view_file"
                | "cat"
                | "head"
                | "tail"
                | "get_file"
                | "fetch_file"
                | "open_file"
                | "read_lines"
                | "delete_file"
                | "remove_file"
                | "patch_file"
                | "replace_file"
                | "truncate_file"
                | "overwrite_file"
                | "touch_file"
                | "save_file"
                | "put_file"
                | "write_to_file"
                | "create_file"
                | "create_dir"
                | "delete_directory"
                | "delete_dir"
                | "remove_directory"
                | "remove_dir"
                | "rmdir"
                | "mkdir"
                | "rename_file"
                | "copy"
                | "cp"
                | "mv"
                | "rm"
                | "touch"
                | "unlink"
                | "unlink_file"
                | "erase"
                | "erase_file"
                | "wipe"
                | "wipe_file"
                | "shred"
                | "shred_file"
                | "truncate"
                | "overwrite"
                | "clean_dir"
                | "purge_dir"
        )
}

/// Standard tools that take no path. They are exempt from the path check. Pathless tools of
/// other servers are exempted by the preset that enables them (`non_file_tools`) or by the user.
pub(super) fn is_builtin_pathless_tool(tool_name: &str) -> bool {
    tool_name == "list_allowed_directories"
}

pub(super) fn is_file_tool(tool_name: &str) -> bool {
    let lower_raw = tool_name.to_lowercase();
    let lower = lower_raw.replace('-', "_");
    is_known_file_tool_name(tool_name)
        || lower.starts_with("read_")
        || lower.starts_with("list_")
        || lower.starts_with("search_")
        || lower.starts_with("get_")
        || lower.starts_with("view_")
        || lower.starts_with("write_")
        || lower.starts_with("edit_")
        || lower.starts_with("create_")
        || lower.starts_with("delete_")
        || lower.starts_with("remove_")
        || lower.starts_with("copy_")
        || lower.starts_with("move_")
        || lower.starts_with("rename_")
        || lower.ends_with("_file")
        || lower.ends_with("_files")
        || lower.ends_with("_directory")
        || lower.ends_with("_dir")
        || lower.ends_with("_read")
        || lower.ends_with("_view")
        || lower_raw.starts_with("read")
        || lower_raw.starts_with("write")
        || lower_raw.starts_with("delete")
        || lower_raw.starts_with("edit")
        || lower_raw.starts_with("create")
        || lower_raw.ends_with("file")
        || lower_raw.ends_with("files")
        || lower_raw.ends_with("directory")
        || lower_raw.ends_with("dir")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifying_tools_by_name_suffix_and_prefix() {
        let modifying = [
            // exact names that no prefix or suffix covers
            "mkdir",
            "rmdir",
            "cp",
            "mv",
            "rm",
            "touch",
            "unlink",
            "erase",
            "wipe",
            "shred",
            "truncate",
            "overwrite",
            "copy",
            "bash",
            "sh",
            "powershell",
            "pwsh",
            "cmd",
            "zsh",
            "fish",
            "wsl",
            "nu",
            "csh",
            "tcsh",
            "shell",
            "terminal",
            "eval",
            "evaluate",
            // suffixes behind a neutral prefix
            "x_write",
            "x_edit",
            "x_create",
            "x_delete",
            "x_remove",
            "x_modify",
            "x_update",
            "x_append",
            "x_patch",
            "x_copy",
            "x_move",
            "x_rename",
            "x_touch",
            "x_save",
            "x_replace",
            "x_erase",
            "x_wipe",
            "x_shred",
            "x_unlink",
            "x_truncate",
            "x_overwrite",
            "x_cmd",
            "x_command",
            "x_shell",
            "x_terminal",
            "x_script",
            "x_eval",
            "x-wipe",
            // camelCase prefixes
            "writeFile",
            "editFile",
            "createIssue",
            "deleteRow",
            "removeItem",
            "modifyUser",
            "updateRecord",
            "appendLog",
            "patchDoc",
            "copyBlob",
            "moveNode",
            "renameKey",
            "truncateTable",
            "touchFile",
            "eraseDisk",
            "wipeData",
            "shredDoc",
            "unlinkPath",
            "overwriteAll",
            "saveDraft",
            "replaceText",
            "putObject",
            "cleanCache",
            "purgeQueue",
            "evalJs",
            "execSql",
            "runTask",
        ];
        for name in modifying {
            assert!(is_modifying_tool(name, &[]), "{name} should be modifying");
        }
        for name in [
            "read_file",
            "list_directory",
            "get_status",
            "search",
            "fetch",
            "query",
            "x_read",
        ] {
            assert!(
                !is_modifying_tool(name, &[]),
                "{name} should not be modifying"
            );
        }
        assert!(is_modifying_tool("Deploy", &["deploy".to_string()]));
        assert!(!is_modifying_tool("deploy", &["other".to_string()]));
    }

    #[test]
    fn protected_files_in_every_spelling() {
        let mut protected = vec![
            "moat.toml".to_string(),
            "fence.toml".to_string(),
            "a/b/.env.local".to_string(),
            ".git. ".to_string(),
            "a/.gitmodules".to_string(),
        ];
        // Backslash paths are one component on Unix, so the text checks must catch them too.
        for name in [".git", ".vscode", ".github", ".ssh", ".aws"] {
            for form in ["{n}", "{n}\\x", "a\\{n}", "a\\{n}\\x"] {
                protected.push(form.replace("{n}", name));
            }
        }
        for form in [".env", ".env\\x", "a\\.env", "a\\.env.x", "a\\.env\\x"] {
            protected.push(form.to_string());
        }
        for name in [
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "authorized_keys",
            "known_hosts",
            ".gitmodules",
            ".gitconfig",
        ] {
            protected.push(name.to_string());
            protected.push(format!("a\\{name}"));
        }
        for path in &protected {
            assert!(
                is_protected_system_file(Path::new(path)),
                "{path} should be protected"
            );
        }
        for path in [
            "a/.gitignore",
            "a\\.gitignore",
            ".environment",
            "my.env",
            "src/main.rs",
            "id_rsa.pub.txt",
        ] {
            assert!(
                !is_protected_system_file(Path::new(path)),
                "{path} should not be protected"
            );
        }
    }

    #[test]
    fn file_tools_by_name() {
        for name in [
            "view_file",
            "cat",
            "head",
            "tail",
            "read_lines",
            "x_files",
            "x_directory",
            "x_dir",
            "x_read",
            "x_view",
            "readme",
            "getFile",
            "listFiles",
            "makeDirectory",
            "tmpdir",
            "list_things",
            "search_web",
            "get_sum",
            "view_x",
            "write_x",
            "edit_x",
            "create_x",
            "delete_x",
            "remove_x",
            "copy_x",
            "move_x",
            "rename_x",
            "x-file",
            "writeX",
            "deleteX",
            "editX",
            "createX",
        ] {
            assert!(is_file_tool(name), "{name} should be a file tool");
        }
        for name in ["fetch", "query", "git_status", "navigate", "sum"] {
            assert!(!is_file_tool(name), "{name} should not be a file tool");
        }
    }
}

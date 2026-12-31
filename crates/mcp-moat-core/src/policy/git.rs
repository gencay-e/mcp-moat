//! Git directories inside the jail.
//!
//! git takes any folder with `HEAD`, `objects` and `refs` for a repository and runs the commands in
//! its `config` (`core.fsmonitor`, ...). `.git` is protected by its name. Under any other name:
//!
//! * the agent cannot make a git directory, because writing a `HEAD` or `commondir` asks first,
//! * it cannot change or move one, because writing beside a `HEAD` file or moving a folder that
//!   has one asks first,
//! * and git tools refuse to use one that is already there, for example in a cloned project,
//!   or a folder that does not exist yet.
//!
//! The first two hold at the time of writing, so they do not depend on when a git tool runs.
use super::*;

pub(super) fn is_git_tool(tool_name: &str) -> bool {
    // Not the tools of a GitHub, GitLab or Gitea server: their paths are not on this machine.
    let name = tool_name.to_ascii_lowercase();
    name.starts_with("git")
        && !["github", "gitlab", "gitea"]
            .iter()
            .any(|service| name.starts_with(service))
}

/// What an argument says that a git tool with several modes does. The name alone, `git_branch` or
/// `git_remote`, sounds as if it only reads.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum GitMode {
    Read,
    /// `git_branch {"mode": "create"}`, like the tool `git_create_branch`
    Create,
    /// Deletes or changes a branch or remote
    Change,
}

pub(super) fn git_mode(call: &ToolCallParams) -> GitMode {
    let direct = git_mode_single(call);
    let decoded = with_decoded_json(call)
        .as_ref()
        .map(git_mode_single)
        .unwrap_or(GitMode::Read);
    direct.max(decoded)
}

fn git_mode_single(call: &ToolCallParams) -> GitMode {
    const READ_MODES: [&str; 13] = [
        "list",
        "show",
        "show-current",
        "show_current",
        "get",
        "get-url",
        "get_url",
        "read",
        "view",
        "status",
        "info",
        "ls",
        "describe",
    ];
    const CHANGE_FLAGS: [&str; 11] = [
        "delete",
        "remove",
        "rename",
        "seturl",
        "setupstream",
        "prune",
        "move",
        "copy",
        "amend",
        "noverify",
        "force",
    ];
    const PROSE_KEYS: [&str; 7] = [
        "message",
        "commitmessage",
        "annotationmessage",
        "title",
        "body",
        "content",
        "description",
    ];
    const MAX_GIT_MODE_DEPTH: usize = 64;
    fn scan_value(value: &serde_json::Value, is_remote: bool, depth: usize) -> GitMode {
        if depth >= MAX_GIT_MODE_DEPTH {
            return GitMode::Change;
        }
        match value {
            serde_json::Value::Object(map) => {
                let mut mode = GitMode::Read;
                for (key, value) in map {
                    let key = norm_key(key);
                    if PROSE_KEYS.contains(&key.as_str()) && !value.is_object() && !value.is_array()
                    {
                        continue;
                    }
                    let text = value.as_str().map(|text| text.trim().to_lowercase());
                    let is_truthy = !value.is_null()
                        && value != &serde_json::Value::Bool(false)
                        && value != &serde_json::Value::from(0)
                        && !text
                            .as_deref()
                            .is_some_and(|t| matches!(t, "" | "false" | "0" | "no"));
                    let found =
                        if ["mode", "operation", "action", "subcommand"].contains(&key.as_str()) {
                            match value {
                                serde_json::Value::Null => GitMode::Read,
                                serde_json::Value::String(_) => {
                                    let t = text.as_deref().unwrap_or("");
                                    let normalized = t.trim_start_matches('-');
                                    let first = normalized.split(['-', '_', ' ']).next();
                                    if READ_MODES.contains(&normalized) {
                                        GitMode::Read
                                    } else if !is_remote
                                        && first == Some("create")
                                        && normalized == "create"
                                    {
                                        GitMode::Create
                                    } else {
                                        // Fail closed: any unknown, mutating, or short-flag mode (e.g.
                                        // -m, -D, seturl, create on git_remote, force-create) is
                                        // treated as a Change.
                                        GitMode::Change
                                    }
                                }
                                _ => GitMode::Change,
                            }
                        } else if CHANGE_FLAGS.contains(&key.as_str()) && is_truthy {
                            GitMode::Change
                        } else if key == "create" && is_truthy {
                            if is_remote {
                                GitMode::Change
                            } else {
                                GitMode::Create
                            }
                        } else {
                            scan_value(value, is_remote, depth + 1)
                        };
                    if found > mode {
                        mode = found;
                    }
                    if matches!(value, serde_json::Value::String(_)) && has_changing_option(value) {
                        return GitMode::Change;
                    }
                }
                mode
            }
            serde_json::Value::Array(items) => items
                .iter()
                .map(|item| scan_value(item, is_remote, depth + 1))
                .max()
                .unwrap_or(GitMode::Read),
            serde_json::Value::String(_) if has_changing_option(value) => GitMode::Change,
            _ => GitMode::Read,
        }
    }
    let is_remote = call
        .name
        .to_ascii_lowercase()
        .replace('-', "_")
        .starts_with("git_remote");
    let Some(args) = call.arguments.as_ref().filter(|args| args.is_object()) else {
        return GitMode::Read;
    };
    scan_value(args, is_remote, 0)
}

/// True if a text in `value` is an option of git that is not known to only read. A server can pass
/// a text on as an option: `--output=<file>` makes `git diff` and `git log` write a file, and
/// `--ext-diff` runs a program.
fn has_changing_option(value: &serde_json::Value) -> bool {
    const READS: [&str; 56] = [
        "-a",
        "-r",
        "-l",
        "-v",
        "-vv",
        "-p",
        "-s",
        "-w",
        "-b",
        "-n",
        "-z",
        "-i",
        "--all",
        "--remotes",
        "--list",
        "--verbose",
        "--show-current",
        "--oneline",
        "--stat",
        "--graph",
        "--decorate",
        "--patch",
        "--no-patch",
        "--name-only",
        "--name-status",
        "--cached",
        "--staged",
        "--numstat",
        "--shortstat",
        "--summary",
        "--no-color",
        "--color",
        "--reverse",
        "--merges",
        "--no-merges",
        "--first-parent",
        "--follow",
        "--max-count",
        "--skip",
        "--since",
        "--until",
        "--after",
        "--before",
        "--author",
        "--grep",
        "--pretty",
        "--format",
        "--date",
        "--unified",
        "--sort",
        "--contains",
        "--merged",
        "--no-merged",
        "--porcelain",
        "--short",
        "--word-diff",
    ];
    match value {
        serde_json::Value::String(text) => text.split_whitespace().any(|word| {
            let name = word.split_once('=').map_or(word, |(name, _)| name);
            let is_count = |start: &str| {
                name.strip_prefix(start).is_some_and(|count| {
                    !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())
                })
            };
            name.len() > 1
                && name.starts_with('-')
                && name != "--"
                && !READS.contains(&name)
                && !["-", "-n", "-U"].into_iter().any(is_count)
        }),
        serde_json::Value::Array(items) => items.iter().any(has_changing_option),
        serde_json::Value::Object(map) => map.values().any(has_changing_option),
        _ => false,
    }
}

/// Some versions of mcp-server-git replace `$NAME`, `${NAME}` and `%NAME%` in the repository.
pub(super) fn has_variable(raw: &str) -> bool {
    raw.contains('$') || raw.matches('%').count() > 1
}

/// True if the tool itself creates a new repository (`git_init` or `git_clone`).
pub(super) fn is_repo_creation_tool(tool_name: &str) -> bool {
    let name = tool_name.to_ascii_lowercase().replace(['-', '_'], "");
    matches!(name.as_str(), "gitinit" | "gitclone")
}

/// True if `raw` names the repository a git tool works in: `repo_path`, `cwd` and so on, or `path`
/// if there is no such argument. Not for `git_init` and `git_clone`, which make the folder.
pub(super) fn is_repository_argument(call: &ToolCallParams, raw: &str) -> bool {
    if is_repo_creation_tool(&call.name) {
        return false;
    }
    let matches_raw = |candidate: &str| {
        if candidate == raw || candidate.trim() == raw.trim() {
            return true;
        }
        candidate
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("file://")
            && parse_file_uri_to_path(candidate).is_ok_and(|parsed| parsed.to_string_lossy() == raw)
    };
    repository_arguments(call).into_iter().any(matches_raw)
        || with_decoded_json(call)
            .as_ref()
            .is_some_and(|decoded| repository_arguments(decoded).into_iter().any(matches_raw))
}

fn repository_arguments(call: &ToolCallParams) -> Vec<&str> {
    let Some(args) = call.arguments.as_ref().and_then(|args| args.as_object()) else {
        return Vec::new();
    };
    let names = |wanted: &[&str]| -> Vec<&str> {
        args.iter()
            .filter(|(key, _)| wanted.contains(&norm_key(key).as_str()))
            .filter_map(|(_, value)| value.as_str())
            .collect()
    };
    let mut repositories = names(&BASE_DIR_KEYS);
    if repositories.is_empty() {
        repositories = names(&["path", "directory"]);
    }
    repositories
}

fn is_dot_git_name(name: &std::ffi::OsStr) -> bool {
    let text = name.to_string_lossy();
    let trimmed = spelling(&text);
    let trimmed = trimmed.trim_end_matches([' ', '.']);
    if cfg!(any(windows, target_os = "macos")) {
        trimmed.eq_ignore_ascii_case(".git")
    } else {
        trimmed == ".git"
    }
}

/// Anything named `HEAD` except a real folder. git also accepts a symlink to a missing file.
fn has_head_file(folder: &Path) -> bool {
    folder
        .join("HEAD")
        .symlink_metadata()
        .is_ok_and(|meta| !meta.is_dir())
}

/// True if a folder below `folder`, or itself, has a `HEAD` file outside `.git`, or a symlink that
/// could lead to one after the move. Gives up with true on a very large tree or read error, so
/// that the operator decides.
fn may_contain_git_dir(folder: &Path) -> bool {
    let mut left = 20_000usize;
    let mut open = vec![folder.to_path_buf()];
    while let Some(folder) = open.pop() {
        if has_head_file(&folder) {
            return true;
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return true;
        };
        for entry in entries {
            left = left.saturating_sub(1);
            if left == 0 {
                return true;
            }
            let Ok(entry) = entry else {
                return true;
            };
            let Ok(kind) = entry.file_type() else {
                return true;
            };
            if kind.is_symlink() {
                return true;
            }
            if kind.is_dir() && !is_dot_git_name(&entry.file_name()) {
                open.push(entry.path());
            }
        }
    }
    false
}

/// The start of a pointer file (`gitdir:`, `commondir`, or `alternates`). Fails closed if the
/// file exceeds 8192 bytes instead of silently truncating.
fn read_bounded_text(path: &Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(8193).read_to_end(&mut buf).ok()?;
    if buf.len() > 8192 {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn is_same_child(canonical: &Path, parent: &Path, entry: &str) -> bool {
    let ignore_case = cfg!(any(windows, target_os = "macos"));
    canonical.parent() == Some(parent)
        && canonical.file_name().is_some_and(|name| {
            let name = name.to_string_lossy();
            name == entry || (ignore_case && name.eq_ignore_ascii_case(entry))
        })
}

impl PolicyEngine {
    /// True if a write to `path` could create a git directory or change one.
    pub(super) fn is_git_directory_write(&self, path: &Path, tool_name: &str) -> bool {
        let ignore_case = cfg!(any(windows, target_os = "macos"));
        let creating_dir = is_dir_creation_tool(tool_name);
        let is_marker = !path.is_dir()
            && !creating_dir
            && path.file_name().is_some_and(|name| {
                let name = spelling(&name.to_string_lossy());
                let name = name
                    .trim_start_matches(|c: char| c.is_whitespace() || c.is_control())
                    .trim_end_matches(|c: char| c.is_whitespace() || c == '.' || c.is_control());
                ["HEAD", "commondir"]
                    .iter()
                    .any(|m| *m == name || (ignore_case && m.eq_ignore_ascii_case(name)))
            });
        // Moving a prepared git directory would put it where a git tool was already allowed.
        let moves_git_dir = path.is_dir() && !creating_dir && may_contain_git_dir(path);
        is_marker
            || moves_git_dir
            || path
                .ancestors()
                .skip(1)
                .take_while(|folder| self.is_within_allowed_roots(folder))
                .any(has_head_file)
    }

    /// Resolves the target of a `gitdir:` or `commondir` pointer, which has to be in the allowed
    /// folders.
    fn verify_pointer_target(&self, base_dir: &Path, raw_target: &str) -> Result<PathBuf> {
        let target = raw_target.trim();
        if target.is_empty() {
            return Err(MoatError::PolicyViolation(
                "Git pointer target is empty".to_string(),
            ));
        }
        // Reject UNC/NT/ADS/null pointers before canonicalize() touches the Windows filesystem.
        validate_no_unc_or_device(target)?;
        let target_path = Path::new(target);
        let joined = if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            base_dir.join(target_path)
        };
        let canonical = joined.canonicalize().map_err(|_| {
            MoatError::PolicyViolation(format!(
                "Git pointer target '{}' could not be resolved",
                target
            ))
        })?;
        if !self.is_within_allowed_roots(&canonical) {
            return Err(MoatError::PathBoundaryViolation {
                attempted: canonical.display().to_string(),
                allowed: self.allowed_roots_summary(),
            });
        }
        Ok(canonical)
    }

    fn verify_alternates(
        &self,
        objects_dir: &Path,
        depth: usize,
        visited: &mut std::collections::HashSet<PathBuf>,
        visits: &mut usize,
    ) -> std::result::Result<(), PathBuf> {
        const MAX_ALTERNATE_VISITS: usize = 256;
        if depth > 5 || *visits >= MAX_ALTERNATE_VISITS {
            return Err(objects_dir.to_path_buf());
        }
        *visits += 1;
        if std::fs::symlink_metadata(objects_dir).is_err() {
            return Ok(());
        }
        let Ok(canon_objects) = objects_dir.canonicalize() else {
            return Err(objects_dir.to_path_buf());
        };
        if !self.is_within_allowed_roots(&canon_objects) {
            return Err(canon_objects);
        }
        if !visited.insert(canon_objects.clone()) {
            return Ok(());
        }
        let info = canon_objects.join("info");
        if std::fs::symlink_metadata(&info).is_err() {
            return Ok(());
        }
        let Ok(canon_info) = info.canonicalize() else {
            return Err(info);
        };
        if !self.is_within_allowed_roots(&canon_info) {
            return Err(canon_info);
        }
        let alternates = canon_info.join("alternates");
        if std::fs::symlink_metadata(&alternates).is_err() {
            return Ok(());
        }
        let Ok(canon_alt) = alternates.canonicalize() else {
            return Err(alternates);
        };
        if !self.is_within_allowed_roots(&canon_alt) || !canon_alt.is_file() {
            return Err(canon_alt);
        }
        let Some(text) = read_bounded_text(&canon_alt) else {
            return Err(canon_alt);
        };
        let mut seen_entries = std::collections::HashSet::new();
        for line in text.lines() {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') || !seen_entries.insert(entry) {
                continue;
            }
            if entry.starts_with('"') {
                return Err(canon_objects.join(entry));
            }
            let alt_objects = self
                .verify_pointer_target(&canon_objects, entry)
                .map_err(|_| canon_objects.join(entry))?;
            self.verify_alternates(&alt_objects, depth + 1, visited, visits)?;
        }
        Ok(())
    }

    fn verify_git_dir_entries(&self, git_dir: &Path) -> std::result::Result<(), PathBuf> {
        let Ok(canon_git_dir) = git_dir.canonicalize() else {
            return Err(git_dir.to_path_buf());
        };
        for entry in ["config", "hooks"] {
            let entry_path = canon_git_dir.join(entry);
            if let Ok(meta) = std::fs::symlink_metadata(&entry_path) {
                let Ok(canonical) = entry_path.canonicalize() else {
                    return Err(entry_path);
                };
                if !self.is_within_allowed_roots(&canonical)
                    || ((meta.file_type().is_symlink()
                        || !is_same_child(&canonical, &canon_git_dir, entry))
                        && !is_protected_system_file(&canonical))
                {
                    return Err(canonical);
                }
            }
        }
        let mut visited = std::collections::HashSet::new();
        let mut visits = 0;
        self.verify_alternates(&canon_git_dir.join("objects"), 0, &mut visited, &mut visits)?;
        Ok(())
    }

    fn verify_commondir(&self, git_dir: &Path) -> std::result::Result<(), PathBuf> {
        let common = git_dir.join("commondir");
        if std::fs::symlink_metadata(&common).is_err() {
            return Ok(());
        }
        let Ok(canonical) = common.canonicalize() else {
            return Err(common);
        };
        if !self.is_within_allowed_roots(&canonical) || !canonical.is_file() {
            return Err(canonical);
        }
        let Some(text) = read_bounded_text(&canonical) else {
            return Err(canonical);
        };
        let resolved = self
            .verify_pointer_target(git_dir, &text)
            .map_err(|_| common.clone())?;
        if !resolved.is_dir() {
            return Err(resolved);
        }
        self.verify_git_dir_entries(&resolved)?;
        Ok(())
    }

    /// Inspects `folder/.git`. Returns:
    /// - `Ok(true)` if `folder` has a valid `.git` inside the allowed roots
    /// - `Ok(false)` if `folder` has no usable `.git`
    /// - `Err(bad_path)` if `.git` (symlink/junction, `gitdir:` file, `commondir`, or
    ///   `config`/`hooks`) points outside the allowed roots or cannot be verified safely.
    fn inspect_dot_git(&self, folder: &Path) -> std::result::Result<bool, PathBuf> {
        let git = folder.join(".git");
        if std::fs::symlink_metadata(&git).is_err() {
            return Ok(false);
        }
        // Unconditionally canonicalize so Windows NTFS junctions (which can report
        // `is_dir() == true` and `is_symlink() == false`) cannot bypass the root check.
        let Ok(canonical) = git.canonicalize() else {
            return Err(git);
        };
        if !self.is_within_allowed_roots(&canonical) {
            return Err(canonical);
        }
        if canonical.is_dir() {
            self.verify_commondir(&canonical)?;
            self.verify_git_dir_entries(&canonical)?;
            return Ok(has_head_file(&canonical));
        }
        if canonical.is_file() {
            let Some(text) = read_bounded_text(&canonical) else {
                return Err(canonical);
            };
            let Some(raw_dir) = text
                .lines()
                .find_map(|line| line.trim().strip_prefix("gitdir:"))
            else {
                return Err(canonical);
            };
            let resolved = self
                .verify_pointer_target(folder, raw_dir)
                .map_err(|_| folder.join(raw_dir.trim()))?;
            if !resolved.is_dir() {
                return Err(resolved);
            }
            self.verify_commondir(&resolved)?;
            self.verify_git_dir_entries(&resolved)?;
            return Ok(has_head_file(&resolved));
        }
        Err(canonical)
    }

    /// True if `path` is in a repository inside the allowed folders.
    pub(super) fn has_repository(&self, path: &Path) -> bool {
        path.ancestors()
            .take_while(|folder| self.is_within_allowed_roots(folder))
            .any(|folder| {
                folder.file_name().is_some_and(is_dot_git_name)
                    || self.inspect_dot_git(folder) == Ok(true)
            })
    }

    /// Returns a `.git` path or pointer target that escapes the allowed folders.
    pub(super) fn find_escaped_dot_git(&self, path: &Path) -> Option<PathBuf> {
        for folder in path
            .ancestors()
            .take_while(|folder| self.is_within_allowed_roots(folder))
        {
            match self.inspect_dot_git(folder) {
                Ok(true) => return None,
                Ok(false) => {}
                Err(escaped) => return Some(escaped),
            }
        }
        None
    }

    /// The repository above the allowed folders that git would use for the folder `path`. Its files
    /// and its history are outside, but git tools would read and commit them.
    pub(super) fn find_outer_repository(&self, path: &Path) -> Option<PathBuf> {
        for folder in path.ancestors() {
            let is_inside = self.is_within_allowed_roots(folder);
            let is_repository = if is_inside {
                self.inspect_dot_git(folder) == Ok(true)
                    || (has_head_file(folder)
                        && (folder.join("objects").exists() || folder.join("commondir").exists()))
            } else {
                folder.join(".git").exists()
                    || (has_head_file(folder)
                        && (folder.join("objects").exists() || folder.join("commondir").exists()))
            };
            if is_inside && (is_repository || folder.file_name().is_some_and(is_dot_git_name)) {
                return None;
            }
            if is_repository {
                return Some(folder.to_path_buf());
            }
        }
        None
    }

    /// The git directory not named `.git` that git would use for the folder `path`: it looks in
    /// each folder for `.git`, then at the folder itself, and goes up.
    pub(super) fn find_unprotected_git_dir(&self, path: &Path) -> Option<PathBuf> {
        for folder in path.ancestors() {
            // Only `.git` itself is safe: a clone cannot contain one, but it can contain a
            // `.github` or `.vscode` with a git directory inside.
            if !self.is_within_allowed_roots(folder)
                || folder
                    .components()
                    .any(|part| is_dot_git_name(part.as_os_str()))
                || self.inspect_dot_git(folder) == Ok(true)
            {
                return None;
            }
            // `commondir` replaces `objects` and `refs`.
            if has_head_file(folder)
                && (folder.join("objects").exists() || folder.join("commondir").exists())
            {
                return Some(folder.to_path_buf());
            }
        }
        None
    }
}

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

/// Some versions of mcp-server-git replace `$NAME`, `${NAME}` and `%NAME%` in the repository.
pub(super) fn has_variable(raw: &str) -> bool {
    raw.contains('$') || raw.matches('%').count() > 1
}

/// True if `raw` names the repository a git tool works in: `repo_path`, `cwd` and so on, or `path`
/// if there is no such argument. Not for `git_init` and `git_clone`, which make the folder.
pub(super) fn is_repository_argument(call: &ToolCallParams, raw: &str) -> bool {
    let tool_name = call.name.to_ascii_lowercase();
    if tool_name.contains("init") || tool_name.contains("clone") {
        return false;
    }
    let Some(args) = call.arguments.as_ref().and_then(|args| args.as_object()) else {
        return false;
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
    repositories.contains(&raw)
}

/// Anything named `HEAD` except a real folder. git also accepts a symlink to a missing file.
fn has_head_file(folder: &Path) -> bool {
    folder
        .join("HEAD")
        .symlink_metadata()
        .is_ok_and(|meta| !meta.is_dir())
}

/// True if a folder below `folder`, or itself, has a `HEAD` file outside `.git`, or a symlink that
/// could lead to one after the move. Gives up with true on a very large tree, so that the
/// operator decides.
fn may_contain_git_dir(folder: &Path) -> bool {
    let mut left = 20_000usize;
    let mut open = vec![folder.to_path_buf()];
    while let Some(folder) = open.pop() {
        if has_head_file(&folder) {
            return true;
        }
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            left = left.saturating_sub(1);
            if left == 0 {
                return true;
            }
            let Ok(kind) = entry.file_type() else {
                return true;
            };
            if kind.is_symlink() {
                return true;
            }
            if kind.is_dir() && entry.file_name() != ".git" {
                open.push(entry.path());
            }
        }
    }
    false
}

impl PolicyEngine {
    /// True if a write to `path` could create a git directory or change one.
    pub(super) fn is_git_directory_write(&self, path: &Path, tool_name: &str) -> bool {
        let is_folder = path.is_dir() || tool_name.to_ascii_lowercase().contains("dir");
        let ignore_case = cfg!(any(windows, target_os = "macos"));
        let is_marker = !is_folder
            && path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                let name = name.trim_end_matches([' ', '.']);
                ["HEAD", "commondir"]
                    .iter()
                    .any(|m| *m == name || (ignore_case && m.eq_ignore_ascii_case(name)))
            });
        // Moving a prepared git directory would put it where a git tool was already allowed.
        let moves_git_dir = path.is_dir()
            && !["create", "make", "mkdir"]
                .iter()
                .any(|verb| tool_name.to_ascii_lowercase().contains(verb))
            && may_contain_git_dir(path);
        is_marker
            || moves_git_dir
            || path
                .ancestors()
                .skip(1)
                .take_while(|folder| self.is_within_allowed_roots(folder))
                .any(has_head_file)
    }

    /// The git directory not named `.git` that git would use for the folder `path`: it looks in
    /// each folder for `.git`, then at the folder itself, and goes up.
    pub(super) fn find_unprotected_git_dir(&self, path: &Path) -> Option<PathBuf> {
        for folder in path.ancestors() {
            // Only `.git` itself is safe: a clone cannot contain one, but it can contain a
            // `.github` or `.vscode` with a git directory inside.
            if !self.is_within_allowed_roots(folder)
                || folder.components().any(|part| part.as_os_str() == ".git")
                || folder.join(".git").exists()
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

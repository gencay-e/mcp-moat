//! Extraction of path-like arguments from tool calls.
use super::*;

/// Argument keys that name the directory other relative paths in the same call refer to.
pub(super) const BASE_DIR_KEYS: [&str; 17] = [
    "repopath",
    "repositorypath",
    "repodir",
    "repo",
    "repository",
    "cwd",
    "workdir",
    "workingdir",
    "workingdirectory",
    "basedir",
    "basepath",
    "root",
    "rootdir",
    "directory",
    "dir",
    "projectdir",
    "workspacedir",
];

pub(super) fn is_relative_path_text(s: &str) -> bool {
    let check = |text: &str| {
        let t = text.trim();
        if t.is_empty() || t.starts_with('/') || t.starts_with('\\') || t.starts_with('~') {
            return false;
        }
        if t.to_ascii_lowercase().starts_with("file://") {
            return false;
        }
        let bytes = t.as_bytes();
        !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    };
    check(s) && check(&percent_decode_repeatedly(s.trim()))
}

/// A relative path next to a base directory key (`repo_path`, `cwd`, ...) can be meant relative to
/// that directory instead of the working directory of mcp-moat. The joined path is checked too.
pub(super) fn resolve_against_base(base: &Option<String>, value: &str) -> String {
    match base {
        Some(b) if is_relative_path_text(value) => {
            format!("{}/{}", b.trim_end_matches(['/', '\\']), value)
        }
        _ => value.to_string(),
    }
}

/// True for argument keys that name a URL (`url`, `uri`, `href`, `source_url`, `urls`).
pub(super) fn is_url_key(k_norm: &str) -> bool {
    ["url", "urls", "uri", "uris", "href"]
        .iter()
        .any(|suffix| k_norm.ends_with(suffix))
}

/// True for `http://` and `https://` URLs. These address the network, not the filesystem.
pub(super) fn is_http_url(s: &str) -> bool {
    let lower = s.trim_start().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Addresses of a remote host that git or a browser takes: `ssh://`, `wss://`, `git@host:a/b.git`.
pub(super) fn is_remote_url(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    if ["ssh://", "git://", "ws://", "wss://"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
        || lower == "about:blank"
    {
        return true;
    }
    let is_name = |text: &str| {
        text.starts_with(|c: char| c.is_ascii_alphanumeric())
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    lower
        .split_once(':')
        .and_then(|(host, _)| host.split_once('@'))
        .is_some_and(|(user, host)| is_name(user) && is_name(host))
}

/// `http://x/../../../a` is a path for a server that joins it with a folder.
fn leaves_its_start(url: &str) -> bool {
    let decoded = percent_decode_repeatedly(url.trim());
    let is_dotdot_host = |auth: &str| {
        let after_user = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
        let host = after_user
            .split([':', '?', '#'])
            .next()
            .unwrap_or(after_user);
        host == ".."
    };
    let path = if let Some((_, after_scheme)) = decoded.split_once("://") {
        // Skip scheme and authority so depth tracks path segments only, except when the
        // authority host itself is `..` (`https://../.env`, `https://..:443/.env`).
        match after_scheme.split_once(['/', '\\']) {
            Some((auth, _)) if is_dotdot_host(auth) => return true,
            Some((_, rest)) => rest,
            None if is_dotdot_host(after_scheme) => return true,
            None => "",
        }
    } else if let Some((_, rest)) = decoded.split_once(':') {
        rest
    } else {
        decoded.as_str()
    };
    let mut depth = 0i32;
    path.split(['/', '\\'])
        .filter(|part| !matches!(*part, "" | "."))
        .any(|part| {
            depth += if part == ".." { -1 } else { 1 };
            part == ".." && depth < 0
        })
}

/// Extracts candidate file paths from `scheme:///...` database URLs in both raw and
/// percent-decoded forms, stripping query/fragment suffixes before and after decoding.
pub(super) fn extract_triple_slash_db_paths(value: &str) -> Vec<String> {
    let trimmed = value.trim();
    let decoded_val = percent_decode_repeatedly(trimmed);
    let mut out = Vec::new();
    for candidate in [trimmed, decoded_val.as_str()] {
        if let Some((scheme, raw_file)) = candidate.split_once(":///") {
            let valid_non_http_scheme = !scheme.is_empty()
                && scheme.as_bytes()[0].is_ascii_alphabetic()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                && !scheme.eq_ignore_ascii_case("http")
                && !scheme.eq_ignore_ascii_case("https");
            if !valid_non_http_scheme {
                continue;
            }
            let pre = raw_file.split(['?', '#']).next().unwrap_or(raw_file);
            if !pre.is_empty() && !out.iter().any(|p| p == pre) {
                out.push(pre.to_string());
            }
            let dec_full = percent_decode_repeatedly(pre);
            let dec = dec_full.split(['?', '#']).next().unwrap_or(&dec_full);
            if !dec.is_empty() && !out.iter().any(|p| p == dec) {
                out.push(dec.to_string());
            }
        }
    }
    out
}

/// Adds the value of a path-like argument to the paths that are checked. `file://` URIs are
/// converted to local paths. An `http(s)` URL under a URL key (`url`, `href`, ...) is not a
/// filesystem path and is skipped; under any other key (`path`, `file`, ...) it is kept and
/// rejected by the lexical validator.
pub(super) fn push_path_candidate(
    paths: &mut Vec<String>,
    value: &str,
    base: &Option<String>,
    url_key: bool,
) {
    if url_key && (is_http_url(value) || is_remote_url(value)) && !leaves_its_start(value) {
        return;
    }
    if value
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("file://")
    {
        if let Ok(parsed) = parse_file_uri_to_path(value) {
            paths.push(parsed.to_string_lossy().to_string());
            return;
        }
    }
    paths.push(resolve_against_base(base, value));
}

/// `as_written`: check a relative path also without the base directory. A server that does not
/// know `cwd` ignores it and opens the path as it is. Only git tools need `repo_path`.
pub(super) fn extract_paths_with_ignored_keys(
    val: &serde_json::Value,
    paths: &mut Vec<String>,
    custom_path_keys: &[String],
    ignore_keys: &[String],
    as_written: bool,
) {
    match val {
        serde_json::Value::Object(map) => {
            let single_keys = [
                "path",
                "filepath",
                "target",
                "targetpath",
                "targetfile",
                "targetdir",
                "targetdirectory",
                "file",
                "filename",
                "directory",
                "dir",
                "cwd",
                "folder",
                "dst",
                "dstpath",
                "dstfile",
                "dest",
                "destination",
                "destpath",
                "destinationpath",
                "destfile",
                "destinationfile",
                "destdir",
                "destinationdir",
                "source",
                "sourcepath",
                "sourcefile",
                "sourcedir",
                "sourcedirectory",
                "src",
                "srcpath",
                "srcfile",
                "srcdir",
                "srcdirectory",
                "from",
                "to",
                "uri",
                "url",
                "inputpath",
                "outputpath",
                "inputfile",
                "outputfile",
                "inpath",
                "outpath",
                "infile",
                "outfile",
                "indir",
                "outdir",
                "oldpath",
                "newpath",
                "oldfile",
                "newfile",
                "olddir",
                "newdir",
                "pathname",
                "location",
                "href",
                "root",
                "rootdir",
                "basepath",
                "basedir",
                "savepath",
                "savedir",
                "savefile",
                "database",
                "dbpath",
                "dbfile",
            ];
            let array_keys = [
                "paths",
                "filepaths",
                "targetpaths",
                "files",
                "targets",
                "directories",
                "folders",
                "sources",
                "destinations",
                "destpaths",
                "sourcepaths",
            ];

            // Every base directory in the call: moat does not know which one the server uses.
            // Remote URLs in `repo`/`repository` (`git_clone`) are validated individually, not
            // used as local prefixes for relative destination paths.
            let mut bases: Vec<Option<String>> = map
                .iter()
                .filter(|(k, _)| {
                    let kn = norm_key(k);
                    BASE_DIR_KEYS.contains(&kn.as_str())
                })
                .filter_map(|(_, v)| {
                    v.as_str()
                        .filter(|base| !is_http_url(base) && !is_remote_url(base))
                        .map(|base| Some(base.to_string()))
                })
                .collect();
            // Every path is joined with every base. A real call has one or two; for a hundred, the
            // `..` below blocks the call instead of making moat slow.
            if bases.len() > 8 {
                paths.push("..".to_string());
                bases.clear();
            }
            if as_written || bases.is_empty() {
                bases.push(None);
            }

            // `path` first: the file that most tools write is the one to show in a prompt.
            let (first, others): (Vec<_>, Vec<_>) = map.iter().partition(|(k, _)| *k == "path");
            for (k, v) in first.into_iter().chain(others) {
                let k_norm = norm_key(k);
                let ignored = ignore_keys.iter().any(|ik| norm_key(ik) == k_norm);
                let matches_custom = custom_path_keys.iter().any(|ck| norm_key(ck) == k_norm);
                let is_git_repo_key =
                    !as_written && ["repo", "repository"].contains(&k_norm.as_str());
                let is_known_key = matches_custom
                    || is_git_repo_key
                    || single_keys.iter().any(|sk| *sk == k_norm)
                    || array_keys.iter().any(|ak| *ak == k_norm)
                    || k_norm.starts_with("file")
                    || k_norm.starts_with("path");
                let mut push = |value: &str, url_key: bool| {
                    // `database_url`, `redirect_uri` and `filter_url` can hold any text. Only a
                    // clear path or a `file:` address counts there.
                    if url_key && !is_known_key {
                        let decoded_val = percent_decode_repeatedly(value.trim());
                        let is_clear_path = is_evident_path(value, false)
                            || is_evident_path(&decoded_val, false)
                            || value.to_ascii_lowercase().contains("file:")
                            || decoded_val.to_ascii_lowercase().contains("file:")
                            || is_protected_system_file(Path::new(value))
                            || is_protected_system_file(Path::new(&decoded_val));
                        if !is_clear_path {
                            // The file of a database: `sqlite:///C:/x.db`, `sqlite:////etc/x.db`
                            for cand in extract_triple_slash_db_paths(value) {
                                if is_evident_path(&cand, false)
                                    || cand.starts_with('/')
                                    || is_protected_system_file(Path::new(&cand))
                                {
                                    paths.push(cand);
                                }
                            }
                            return;
                        }
                    }
                    let treat_as_url = url_key || is_git_repo_key;
                    if BASE_DIR_KEYS.contains(&k_norm.as_str()) || !is_relative_path_text(value) {
                        push_path_candidate(paths, value, &None, treat_as_url);
                    } else {
                        for base in &bases {
                            push_path_candidate(paths, value, base, treat_as_url);
                        }
                        // `path` of a git tool can also be the repository.
                        if !as_written
                            && ["path", "directory"].contains(&k_norm.as_str())
                            && Path::new(value).is_dir()
                        {
                            push_path_candidate(paths, value, &None, treat_as_url);
                        }
                    }
                };
                let url_key = is_url_key(&k_norm);
                let is_path_key = !ignored
                    && (is_known_key
                        || url_key
                        || k_norm.ends_with("path")
                        || k_norm.ends_with("paths")
                        || k_norm.ends_with("dir")
                        || k_norm.ends_with("directory")
                        || k_norm.ends_with("folder")
                        || k_norm.ends_with("directories")
                        || k_norm.ends_with("folders")
                        || k_norm.ends_with("file")
                        || k_norm.ends_with("files"));

                if is_path_key {
                    if let Some(s) = v.as_str() {
                        // Python servers also accept a list written as a JSON string. Push only the
                        // decoded items so Windows JSON strings don't fail on their inner colon.
                        let parsed_list = s
                            .trim_start()
                            .starts_with('[')
                            .then(|| serde_json::from_str::<Vec<String>>(s).ok())
                            .flatten();
                        if let Some(items) = parsed_list {
                            for item in &items {
                                push(item, url_key);
                            }
                        } else {
                            push(s, url_key);
                        }
                    } else if let Some(arr) = v.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                push(s, url_key);
                            }
                        }
                    } else if let Some(files) = v.as_object().filter(|_| {
                        matches_custom
                            || (k_norm.starts_with("file") && k_norm.ends_with('s'))
                            || ["filemap", "filesmap", "filedata", "pathmap", "pathcontents"]
                                .contains(&k_norm.as_str())
                            || ["files", "paths", "folders", "directories"]
                                .iter()
                                .any(|end| k_norm.ends_with(end))
                    }) {
                        // `{"files": {"src/a.txt": "content"}}`, but not the routes of an OpenAPI
                        // file, `{"paths": {"/users": {"get": {}}}}`
                        let all_texts = files.values().all(|v| v.is_string() || v.is_null());
                        for name in files.keys() {
                            if k_norm != "paths"
                                || all_texts
                                || is_evident_name(name)
                                || is_protected_system_file(Path::new(name))
                            {
                                push(name, url_key);
                            }
                        }
                    }
                }
                if v.is_object() || v.is_array() {
                    extract_paths_with_ignored_keys(
                        v,
                        paths,
                        custom_path_keys,
                        ignore_keys,
                        as_written,
                    );
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                extract_paths_with_ignored_keys(
                    item,
                    paths,
                    custom_path_keys,
                    ignore_keys,
                    as_written,
                );
            }
        }
        _ => {}
    }
}

/// Argument names whose values are text. Text is only treated as a path if it is exactly the
/// absolute path of an existing file.
const TEXT_KEYS: [&str; 20] = [
    "content",
    "contents",
    "text",
    "body",
    "query",
    "message",
    "pattern",
    "regex",
    "glob",
    "prompt",
    "description",
    "title",
    "comment",
    "sql",
    "data",
    "oldtext",
    "newtext",
    "oldstring",
    "newstring",
    "thought",
];

/// Argument names whose values are a command. The command filter handles a string or a list of
/// strings: it blocks the call or asks the operator. Anything nested deeper is searched for paths.
const COMMAND_KEYS: [&str; 11] = [
    "executable",
    "program",
    "line",
    "args",
    "arguments",
    "parameters",
    "params",
    "script",
    "code",
    "input",
    "expression",
];

/// Adds every value that is a path by its form, whatever its argument is called.
pub(super) fn extract_evident_paths(
    val: &serde_json::Value,
    paths: &mut Vec<String>,
    ignore_keys: &[String],
    is_text: bool,
) {
    visit_evident_paths(val, paths, ignore_keys, is_text, true, true);
}

/// Like [`extract_evident_paths`], but also inspects command keys (for `prompts/get`, where no
/// separate command filter runs).
pub(super) fn extract_evident_paths_all_keys(
    val: &serde_json::Value,
    paths: &mut Vec<String>,
    ignore_keys: &[String],
    is_text: bool,
) {
    visit_evident_paths(val, paths, ignore_keys, is_text, true, false);
}

/// Names in an object can be paths as well, but not patterns such as `~/*` in a tsconfig.
fn is_evident_name(name: &str) -> bool {
    !name.contains('*') && is_evident_path(name, false)
}

fn visit_evident_paths(
    val: &serde_json::Value,
    paths: &mut Vec<String>,
    ignore_keys: &[String],
    is_text: bool,
    names_are_checked: bool,
    skip_command_keys: bool,
) {
    match val {
        serde_json::Value::String(s) => {
            // Leading spaces or percent-encoding would make an absolute path look relative, and a
            // file name can end with a space.
            let trimmed = s.trim();
            let decoded = percent_decode_repeatedly(trimmed);
            let mut candidates = vec![s.as_str(), trimmed, decoded.as_str()];
            candidates.dedup();
            for candidate in candidates {
                if is_evident_path(candidate, is_text) {
                    push_path_candidate(paths, candidate, &None, false);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                visit_evident_paths(item, paths, ignore_keys, is_text, true, skip_command_keys);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let k_norm = norm_key(k);
                if names_are_checked && is_evident_name(k) {
                    push_path_candidate(paths, k, &None, false);
                }
                if ignore_keys.iter().any(|ik| norm_key(ik) == k_norm) {
                    // The value is no path, but an object in it has arguments of its own.
                    let objects = match v {
                        serde_json::Value::Array(items) => items.iter().collect(),
                        _ => vec![v],
                    };
                    for value in objects.into_iter().filter(|v| v.is_object()) {
                        visit_evident_paths(
                            value,
                            paths,
                            ignore_keys,
                            false,
                            false,
                            skip_command_keys,
                        );
                    }
                    continue;
                }
                if skip_command_keys
                    && (is_command_key(&k_norm) || COMMAND_KEYS.contains(&k_norm.as_str()))
                    && !extract_strings_from_value(v).is_empty()
                    && !v
                        .as_array()
                        .is_some_and(|items| items.iter().any(|i| !i.is_string()))
                {
                    continue;
                }
                visit_evident_paths(
                    v,
                    paths,
                    ignore_keys,
                    TEXT_KEYS.contains(&k_norm.as_str()),
                    true,
                    skip_command_keys,
                );
            }
        }
        _ => {}
    }
}

/// `C:/x` or `C:\x`.
pub(super) fn has_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
}

/// `\Users\x`, but not a regular expression such as `\d+`.
fn has_rooted_backslash_path(s: &str) -> bool {
    s.strip_prefix('\\')
        .and_then(|rest| rest.split(['/', '\\']).next())
        .is_some_and(|first| !first.is_empty() && Path::new("/").join(first).exists())
}

/// `//server/share` or `//?/C:/x`, but not a comment (`// text`) or a short XPath (`//button`).
fn is_unc_with_slashes(s: &str) -> bool {
    s.strip_prefix("//").is_some_and(|rest| {
        rest.split_once(['/', '\\'])
            .is_some_and(|(server, _)| !server.is_empty() && !server.contains(' '))
    })
}

/// `~/x`, `../x`, `file:/x`, a drive or UNC path, or an absolute path whose first component
/// exists. The last condition keeps API routes (`/v1/users`) and XPath (`//button`) out. In a
/// text argument only the absolute path of an existing file counts.
fn is_evident_path(s: &str, is_text: bool) -> bool {
    if s.is_empty() {
        return false;
    }
    // Text of several lines is no path, except for a server that resolves the `..` in
    // `/x\n/../etc/passwd` before it opens the file.
    if s.contains('\n') {
        let mut resolved: Vec<&str> = Vec::new();
        for segment in s
            .split(['/', '\\'])
            .filter(|segment| !["", "."].contains(segment))
        {
            if segment == ".." {
                resolved.pop();
            } else {
                resolved.push(segment);
            }
        }
        let absolute = s.starts_with('/')
            && resolved
                .first()
                .is_some_and(|first| Path::new("/").join(first).exists());
        let starts_as_path = absolute
            || has_drive_prefix(s)
            || s.to_ascii_lowercase().starts_with("file:/")
            || ["./", "../", "~/", ".\\", "..\\", "~\\"]
                .iter()
                .any(|start| s.starts_with(start));
        // If a line break is left, it is a text such as a stack trace.
        let left = resolved.iter().any(|segment| segment.contains('\n'));
        return !is_text && starts_as_path && !left && has_traversal_component(s);
    }
    // On Windows two separators start a network or device path. Never ask the file system about
    // it: the question alone opens a connection to that server.
    // Three or more are a local path (`///Windows/win.ini`).
    let rest = s.trim_start_matches(['/', '\\']);
    let separators = s.len() - rest.len();
    if cfg!(windows) && separators > 1 {
        let local = separators > 2 && !rest.starts_with(' ') && !rest.is_empty();
        return !is_text && (local || !s.starts_with("//") || is_unc_with_slashes(s));
    }
    if is_text {
        let path = Path::new(s);
        return path.is_absolute() && path.is_file();
    }
    let normalized_prefix = s.replace('\\', "/").to_ascii_lowercase();
    if FORBIDDEN_NT_PREFIXES
        .iter()
        .any(|prefix| normalized_prefix.starts_with(prefix))
    {
        return true;
    }
    if has_drive_prefix(s)
        || s.to_ascii_lowercase().starts_with("file:/")
        || s.starts_with("\\\\")
        || (cfg!(windows) && (has_rooted_backslash_path(s) || is_unc_with_slashes(s)))
        || s == "~"
        || s.starts_with("~/")
        || s.starts_with("~\\")
        || (has_traversal_component(s) && (!is_http_url(s) || leaves_its_start(s)))
    {
        return true;
    }
    s.starts_with('/')
        && s.split('/')
            .find(|segment| !segment.is_empty())
            .is_some_and(|first| Path::new("/").join(first).exists())
}

/// Arguments that hold plain text, also if the text is JSON (a file to write, a search pattern).
const PLAIN_TEXT_KEYS: [&str; 23] = [
    "content",
    "contents",
    "text",
    "body",
    "message",
    "prompt",
    "description",
    "title",
    "comment",
    "sql",
    "pattern",
    "regex",
    "glob",
    "oldtext",
    "newtext",
    "oldstring",
    "newstring",
    "oldstr",
    "newstr",
    "newcontent",
    "oldcontent",
    "thought",
    "observations",
];

/// The official Python SDK turns a string argument that holds a JSON object or list into that
/// object or list if the tool does not take text there, because some clients send it like that.
/// Returns the arguments as such a server sees them, or `None` if there is no such string.
/// An error means that Python may read a value that moat cannot (`NaN`, very deep nesting).
pub(super) fn decode_json_strings(
    args: Option<&serde_json::Value>,
) -> std::result::Result<Option<serde_json::Value>, String> {
    const MAX_JSON_DECODE_DEPTH: usize = 8;
    const MAX_TOTAL_JSON_DEPTH: usize = 128;

    fn decode_value(
        val: &serde_json::Value,
        key_name: &str,
        is_plain_text: bool,
        decode_depth: usize,
        total_depth: usize,
    ) -> std::result::Result<Option<serde_json::Value>, String> {
        if decode_depth > MAX_JSON_DECODE_DEPTH || total_depth > MAX_TOTAL_JSON_DEPTH {
            return Err(format!(
                "The JSON nesting in '{key_name}' exceeded the verification limit"
            ));
        }
        match val {
            serde_json::Value::String(raw) if !is_plain_text => {
                let text = raw.trim();
                let inner = match (text.chars().next(), text.chars().last()) {
                    (Some('{'), Some('}')) | (Some('['), Some(']')) => text[1..].trim_start(),
                    _ => return Ok(None),
                };
                match serde_json::from_str::<serde_json::Value>(text) {
                    Ok(_) if crate::protocol::has_duplicate_json_keys(text) => Err(format!(
                        "The JSON text in '{key_name}' has the same key twice"
                    )),
                    Ok(parsed) => {
                        let nested = decode_value(
                            &parsed,
                            key_name,
                            false,
                            decode_depth + 1,
                            total_depth + 1,
                        )?;
                        Ok(Some(nested.unwrap_or(parsed)))
                    }
                    // Other text in brackets, such as `[draft] notes`, `[0-9]` or a CSS selector, is fine.
                    Err(_)
                        if inner.starts_with('"')
                            || (text.starts_with('[')
                                && text.contains('"')
                                && (inner.starts_with(['{', '[', '-'])
                                    || inner.starts_with(|c: char| c.is_ascii_digit())
                                    || ["NaN", "Infinity", "null", "true", "false"]
                                        .iter()
                                        .any(|word| inner.starts_with(word)))) =>
                    {
                        Err(format!(
                            "The JSON text in '{key_name}' could not be verified"
                        ))
                    }
                    Err(_) => Ok(None),
                }
            }
            serde_json::Value::Object(map) => {
                let mut changed: Option<serde_json::Map<String, serde_json::Value>> = None;
                for (k, v) in map {
                    let plain = PLAIN_TEXT_KEYS.contains(&norm_key(k).as_str());
                    if let Some(new_v) = decode_value(v, k, plain, decode_depth, total_depth + 1)? {
                        changed.get_or_insert_with(|| map.clone())[k] = new_v;
                    }
                }
                Ok(changed.map(serde_json::Value::Object))
            }
            serde_json::Value::Array(items) => {
                let mut changed: Option<Vec<serde_json::Value>> = None;
                for (idx, item) in items.iter().enumerate() {
                    if let Some(new_item) =
                        decode_value(item, key_name, is_plain_text, decode_depth, total_depth + 1)?
                    {
                        changed.get_or_insert_with(|| items.clone())[idx] = new_item;
                    }
                }
                Ok(changed.map(serde_json::Value::Array))
            }
            _ => Ok(None),
        }
    }

    let Some(args) = args.filter(|a| a.is_object()) else {
        return Ok(None);
    };
    decode_value(args, "arguments", false, 0, 0)
}

pub fn extract_all_path_arguments(call: &ToolCallParams, custom_keys: &[String]) -> Vec<String> {
    extract_all_path_arguments_ignoring(call, custom_keys, &[])
}

/// Like [`extract_all_path_arguments`], but values of the keys in `ignore_keys` are not paths.
pub fn extract_all_path_arguments_ignoring(
    call: &ToolCallParams,
    custom_keys: &[String],
    ignore_keys: &[String],
) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(args) = &call.arguments {
        let as_written = !super::git::is_git_tool(&call.name);
        extract_paths_with_ignored_keys(args, &mut paths, custom_keys, ignore_keys, as_written);
    }
    paths
}

pub(super) fn find_args_in_value(val: &serde_json::Value) -> Option<String> {
    let arg_keys = ["args", "arguments", "parameters", "params"];
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let k_norm = norm_key(k);
                if arg_keys.iter().any(|&ak| ak == k_norm) {
                    if let Some(s) = v.as_str() {
                        return Some(s.to_string());
                    } else if let Some(arr) = v.as_array() {
                        let parts: Vec<&str> =
                            arr.iter().filter_map(|item| item.as_str()).collect();
                        if !parts.is_empty() {
                            return Some(parts.join(" "));
                        }
                    }
                }
            }
            for v in map.values() {
                if v.is_object() || v.is_array() {
                    if let Some(res) = find_args_in_value(v) {
                        return Some(res);
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(res) = find_args_in_value(item) {
                    return Some(res);
                }
            }
        }
        _ => {}
    }
    None
}

pub(super) fn extract_strings_from_value(v: &serde_json::Value) -> Vec<String> {
    if let Some(s) = v.as_str() {
        if !s.is_empty() {
            return vec![s.to_string()];
        }
    } else if let Some(arr) = v.as_array() {
        let parts: Vec<&str> = arr.iter().filter_map(|item| item.as_str()).collect();
        if !parts.is_empty() {
            return vec![parts.join(" ")];
        }
    }
    Vec::new()
}

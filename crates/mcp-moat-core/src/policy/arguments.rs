//! Extraction of path-like arguments from tool calls.
use super::*;

/// Argument keys that name the directory other relative paths in the same call refer to.
pub(super) const BASE_DIR_KEYS: [&str; 7] = [
    "repopath",
    "repositorypath",
    "repodir",
    "cwd",
    "workdir",
    "workingdir",
    "workingdirectory",
];

pub(super) fn is_relative_path_text(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.starts_with('/') || t.starts_with('\\') || t.starts_with('~') {
        return false;
    }
    if t.to_ascii_lowercase().starts_with("file://") {
        return false;
    }
    let bytes = t.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// A relative path next to a base directory key (`repo_path`, `cwd`, ...) is meant relative to
/// that directory, not relative to the working directory of mcp-moat. The joined path is checked.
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
    if url_key && is_http_url(value) {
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

pub(super) fn extract_paths_with_ignored_keys(
    val: &serde_json::Value,
    paths: &mut Vec<String>,
    custom_path_keys: &[String],
    ignore_keys: &[String],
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

            let base: Option<String> = map.iter().find_map(|(k, v)| {
                let kn = k.to_lowercase().replace(['_', '-'], "");
                if BASE_DIR_KEYS.contains(&kn.as_str()) {
                    v.as_str().map(String::from)
                } else {
                    None
                }
            });
            let no_base: Option<String> = None;

            for (k, v) in map {
                let k_norm = k.to_lowercase().replace(['_', '-'], "");
                let ignored = ignore_keys
                    .iter()
                    .any(|ik| ik.to_lowercase().replace(['_', '-'], "") == k_norm);
                let base_ref = if BASE_DIR_KEYS.contains(&k_norm.as_str()) {
                    &no_base
                } else {
                    &base
                };
                let matches_custom = custom_path_keys
                    .iter()
                    .any(|ck| ck.to_lowercase().replace(['_', '-'], "") == k_norm);
                let is_path_key = !ignored
                    && (matches_custom
                        || single_keys.iter().any(|sk| *sk == k_norm)
                        || array_keys.iter().any(|ak| *ak == k_norm)
                        || k_norm.ends_with("path")
                        || k_norm.ends_with("paths")
                        || k_norm.ends_with("dir")
                        || k_norm.ends_with("directory")
                        || k_norm.ends_with("folder")
                        || k_norm.ends_with("directories")
                        || k_norm.ends_with("folders")
                        || k_norm.ends_with("file")
                        || k_norm.ends_with("files")
                        || k_norm.starts_with("file")
                        || k_norm.starts_with("path"));

                if is_path_key {
                    let url_key = is_url_key(&k_norm);
                    if let Some(s) = v.as_str() {
                        push_path_candidate(paths, s, base_ref, url_key);
                    } else if let Some(arr) = v.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                push_path_candidate(paths, s, base_ref, url_key);
                            }
                        }
                    }
                }
                if v.is_object() || v.is_array() {
                    extract_paths_with_ignored_keys(v, paths, custom_path_keys, ignore_keys);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                extract_paths_with_ignored_keys(item, paths, custom_path_keys, ignore_keys);
            }
        }
        _ => {}
    }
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
        extract_paths_with_ignored_keys(args, &mut paths, custom_keys, ignore_keys);
    }
    paths
}

pub(super) fn find_args_in_value(val: &serde_json::Value) -> Option<String> {
    let arg_keys = ["args", "arguments", "parameters", "params"];
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let k_norm = k.to_lowercase().replace(['_', '-'], "");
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

//! Path jail: secure resolution against the allowed roots and lexical path checks.
use super::*;
use std::ffi::{OsStr, OsString};
use unicode_normalization::UnicodeNormalization;

impl PolicyEngine {
    /// Hardened path validation: Lexical fast-fail, component-by-component symlink check, inode check
    pub fn validate_path_secure(&self, raw_path: &str) -> Result<PathBuf> {
        if raw_path.trim().is_empty() {
            return Err(MoatError::PolicyViolation(
                "Path must not be empty".to_string(),
            ));
        }
        // Step 1: Lexical Fast-Fail Checks (Zero I/O, prevents Windows NTLM Coercion)
        validate_lexical_syntax(raw_path)?;
        // Home directory shorthand (`~/x`, `~user/x`): it would be checked as a relative name, but
        // servers such as server-filesystem expand it to the home directory.
        let decoded = percent_decode_repeatedly(raw_path.trim());
        if decoded.starts_with('~') {
            return Err(MoatError::PolicyViolation(
                "Paths starting with '~' are prohibited, use the full path".to_string(),
            ));
        }
        // " /etc/x", "%2fetc%2fx" and "/%5cserver/share" would look like relative or local paths
        // while a server that trims or decodes its input opens an absolute or UNC/NT path.
        let separators = ['/', '\\'];
        if (!raw_path.starts_with(separators) && decoded.starts_with(separators))
            || (!has_drive_prefix(raw_path) && has_drive_prefix(&decoded))
        {
            return Err(MoatError::PolicyViolation(
                "Absolute paths with leading spaces or percent-encoding are prohibited".to_string(),
            ));
        }
        if decoded != raw_path.trim() {
            validate_lexical_syntax(&decoded)?;
        }
        validate_path_segments(raw_path)?;

        let candidate = Path::new(raw_path);
        let absolute_target = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(candidate))
                .unwrap_or_else(|_| candidate.to_path_buf())
        };

        // Step 2: Resolve every existing component, then retain the deepest existing ancestor
        // for a new destination. This supports a/b/c where a does not exist yet.
        let components: Vec<_> = absolute_target.components().collect();
        let mut verified_prefix = PathBuf::new();
        let mut missing_segments = Vec::new();
        let mut missing_started = false;
        for (index, component) in components.iter().enumerate() {
            match component {
                Component::Prefix(p) => verified_prefix.push(p.as_os_str()),
                Component::RootDir => verified_prefix.push(Component::RootDir.as_os_str()),
                Component::Normal(segment) => {
                    if missing_started {
                        missing_segments.push(segment.to_os_string());
                        continue;
                    }
                    let segment = &name_on_disk(&verified_prefix, segment)?;
                    verified_prefix.push(segment);

                    let has_descendants = components[index + 1..]
                        .iter()
                        .any(|c| matches!(c, Component::Normal(_)));

                    // If component exists, inspect metadata without following symlinks
                    match std::fs::symlink_metadata(&verified_prefix) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                // Resolve symlink target immediately and ensure it remains inside boundary.
                                let target = std::fs::read_link(&verified_prefix)?;
                                let resolved = if target.is_absolute() {
                                    target
                                } else {
                                    verified_prefix
                                        .parent()
                                        .unwrap_or(Path::new("."))
                                        .join(target)
                                };

                                let canonical_target = resolved.canonicalize()?;
                                let before_jail = verified_prefix
                                    .parent()
                                    .map(|parent| {
                                        parent
                                            .canonicalize()
                                            .map(|p| !self.is_within_allowed_roots(&p))
                                    })
                                    .transpose()?
                                    .unwrap_or(true);
                                let is_allowed_prefix_symlink = before_jail
                                    && has_descendants
                                    && canonical_target.is_dir()
                                    && self.is_ancestor_of_allowed_root(&canonical_target);
                                if !self.is_within_allowed_roots(&canonical_target)
                                    && !is_allowed_prefix_symlink
                                {
                                    return Err(MoatError::PathBoundaryViolation {
                                        attempted: canonical_target.display().to_string(),
                                        allowed: self.allowed_roots_summary(),
                                    });
                                }
                                if has_descendants && !canonical_target.is_dir() {
                                    return Err(MoatError::PolicyViolation(
                                        "A path ancestor is not a directory".to_string(),
                                    ));
                                }
                                verified_prefix = canonical_target;
                            } else if has_descendants && !meta.is_dir() {
                                return Err(MoatError::PolicyViolation(
                                    "A path ancestor is not a directory".to_string(),
                                ));
                            }

                            // Hardlink check: fail closed if the platform cannot report links.
                            if meta.is_file() && !meta.file_type().is_symlink() {
                                let links = hardlink_count(&verified_prefix)?;
                                if links > 1 {
                                    return Err(MoatError::PolicyViolation(format!(
                                        "Hardlink alias detected on '{}' (link count = {links}). Access denied.",
                                        verified_prefix.display()
                                    )));
                                }
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            missing_started = true;
                            verified_prefix.pop();
                            missing_segments.push(segment.to_os_string());
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Component::CurDir => {
                    // Current directory component '.' is a harmless no-op
                    continue;
                }
                Component::ParentDir => {
                    return Err(MoatError::PolicyViolation(
                        "Illegal traversal component in path resolution".to_string(),
                    ));
                }
            }
        }

        // Step 3: Canonicalize the destination, or the deepest existing ancestor for a new path.
        let final_canonical = if missing_started {
            let canonical_ancestor = verified_prefix.canonicalize()?;
            if !self.is_within_allowed_roots(&canonical_ancestor) {
                return Err(MoatError::PathBoundaryViolation {
                    attempted: canonical_ancestor.display().to_string(),
                    allowed: self.allowed_roots_summary(),
                });
            }
            missing_segments
                .into_iter()
                .fold(canonical_ancestor, |path, segment| path.join(segment))
        } else {
            verified_prefix.canonicalize()?
        };

        if !self.is_within_allowed_roots(&final_canonical) {
            return Err(MoatError::PathBoundaryViolation {
                attempted: final_canonical.display().to_string(),
                allowed: self.allowed_roots_summary(),
            });
        }

        // A symlink may resolve to a multiply-linked file inside the jail.
        // Check the resolved target as well as the lexical path components.
        if !missing_started && final_canonical.is_file() && hardlink_count(&final_canonical)? > 1 {
            return Err(MoatError::PolicyViolation(
                "Hardlink alias detected on resolved target. Access denied.".to_string(),
            ));
        }

        // The name in the call counts as well as the resolved one: `.env` can be a symlink.
        for path in [&final_canonical, &absolute_target] {
            if let Some(name) = self.blocked_name(path) {
                return Err(MoatError::PolicyViolation(format!(
                    "'{name}' is listed in blocked_files and must not be read or changed"
                )));
            }
        }

        Ok(final_canonical)
    }

    /// The part of `path` below the allowed folder that matches an entry of `blocked_files`.
    pub(super) fn blocked_name(&self, path: &Path) -> Option<String> {
        if self.config.blocked_files.is_empty() {
            return None;
        }
        let below_root = self
            .canonical_allowed_roots
            .iter()
            .chain(&self.config.allowed_paths)
            .find_map(|root| {
                // Windows: a canonical root begins with `\\\\?\\`, a path as written does not.
                let text = root.to_string_lossy();
                let plain = Path::new(text.strip_prefix(r"\\?\").unwrap_or(&text));
                strip_root_prefix(path, root).or_else(|| strip_root_prefix(path, plain))
            })
            .unwrap_or(path);
        below_root.components().find_map(|part| {
            let Component::Normal(name) = part else {
                return None;
            };
            let name = name.to_string_lossy();
            let plain = |name: &str| {
                folded(&spelling(name))
                    .trim_start_matches(|c: char| c.is_whitespace() || c.is_control())
                    .trim_end_matches(|c: char| c.is_whitespace() || c == '.' || c.is_control())
                    .to_string()
            };
            let names = [plain(&name), plain(&percent_decode_repeatedly(&name))];
            self.config
                .blocked_files
                .iter()
                .any(|pattern| names.iter().any(|name| matches_name(&plain(pattern), name)))
                .then(|| name.into_owned())
        })
    }

    /// Bounded check whether an existing directory contains any blocked file or folder.
    /// Fails closed on read errors, symlinks, or exceeding the entry budget.
    pub(super) fn directory_contains_blocked(&self, dir: &Path) -> Option<String> {
        if self.config.blocked_files.is_empty() || !dir.is_dir() {
            return None;
        }
        let mut left = 20_000usize;
        let mut open = vec![dir.to_path_buf()];
        while let Some(folder) = open.pop() {
            let entries = match std::fs::read_dir(&folder) {
                Ok(entries) => entries,
                Err(_) => return Some("<unverified directory>".to_string()),
            };
            for entry in entries {
                left = left.saturating_sub(1);
                if left == 0 {
                    return Some("<unverified directory>".to_string());
                }
                let Ok(entry) = entry else {
                    return Some("<unverified directory>".to_string());
                };
                let entry_path = entry.path();
                if let Some(name) = self.blocked_name(&entry_path) {
                    return Some(name);
                }
                let Ok(kind) = entry.file_type() else {
                    return Some("<unverified directory>".to_string());
                };
                if kind.is_symlink() {
                    return Some("<symlink in directory>".to_string());
                }
                if kind.is_dir() {
                    open.push(entry_path);
                }
            }
        }
        None
    }

    /// Bounded check whether an existing directory contains any protected file or folder
    /// by its name (`.git`, `.env`, agent settings). `contains_protected_target` compares
    /// `protected_files` and `audit_log` itself, which does not need the walk.
    /// Fails closed on read errors, symlinks, or exceeding the entry budget.
    fn directory_contains_protected(dir: &Path) -> bool {
        if !dir.is_dir() {
            return false;
        }
        let mut left = 20_000usize;
        let mut open = vec![dir.to_path_buf()];
        while let Some(folder) = open.pop() {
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
                let entry_path = entry.path();
                if is_protected_system_file(&entry_path) {
                    return true;
                }
                let Ok(kind) = entry.file_type() else {
                    return true;
                };
                if kind.is_symlink() {
                    return true;
                }
                if kind.is_dir() {
                    open.push(entry_path);
                }
            }
        }
        false
    }

    /// True if `path` is an allowed folder itself, or a folder above the audit log or an entry of
    /// `protected_files` (which has the `--config` file), or contains a protected entry.
    pub(super) fn contains_protected_target(&self, path: &Path) -> bool {
        self.is_allowed_root(path)
            || self
                .config
                .protected_files
                .iter()
                .chain(&self.config.audit_log)
                .filter_map(|protected| absolute_normalized_path(protected))
                .any(|protected| {
                    protected
                        .ancestors()
                        .skip(1)
                        .any(|folder| same_file_or_path(folder, path))
                })
            || Self::directory_contains_protected(path)
    }

    fn is_allowed_root(&self, path: &Path) -> bool {
        path.canonicalize()
            .is_ok_and(|canonical| self.canonical_allowed_roots.contains(&canonical))
    }

    /// A protected file, or an allowed folder itself (against renaming and deletion).
    pub fn is_protected_target(&self, path: &Path) -> bool {
        self.is_allowed_root(path) || self.is_protected_file(path)
    }

    pub(super) fn is_protected_file(&self, path: &Path) -> bool {
        if is_protected_system_file(path) {
            return true;
        }
        if self.config.protected_files.iter().any(|protected| {
            // An entry that is a folder protects everything in it.
            same_file_or_path(path, protected)
                || (protected.is_dir()
                    && path
                        .ancestors()
                        .skip(1)
                        .any(|folder| same_file_or_path(folder, protected)))
        }) {
            return true;
        }
        if let Some(audit_path) = &self.config.audit_log {
            if same_file_or_path(path, audit_path) {
                return true;
            }
            if let (Ok(c1), Ok(c2)) = (path.canonicalize(), audit_path.canonicalize()) {
                if c1 == c2 {
                    return true;
                }
            }
            let s = path.to_string_lossy().to_lowercase().replace('\\', "/");
            let audit_s = audit_path
                .to_string_lossy()
                .to_lowercase()
                .replace('\\', "/");
            let audit_trimmed = audit_s.trim_start_matches("./");
            if s == audit_s || s.ends_with(&format!("/{}", audit_trimmed)) {
                return true;
            }
        }
        false
    }

    pub(super) fn is_within_allowed_roots(&self, target: &Path) -> bool {
        self.canonical_allowed_roots
            .iter()
            .any(|root| target.starts_with(root))
    }

    pub(super) fn is_ancestor_of_allowed_root(&self, target: &Path) -> bool {
        self.canonical_allowed_roots
            .iter()
            .any(|root| root.starts_with(target))
    }

    pub fn allowed_roots_summary(&self) -> String {
        self.canonical_allowed_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub(super) fn validate_path_segments(raw_path: &str) -> Result<()> {
    for component in Path::new(raw_path).components() {
        if let Component::Normal(segment) = component {
            let text = segment.to_str().ok_or_else(|| {
                MoatError::PolicyViolation("Path contains a non-UTF-8 segment".to_string())
            })?;
            validate_lexical_syntax(text)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn hardlink_count(path: &Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(path)?.nlink())
}

#[cfg(windows)]
pub(super) fn hardlink_count(path: &Path) -> Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let file = std::fs::File::open(path)?;
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // The File owns the handle for the full duration of this call.
    let succeeded = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) };
    if succeeded == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(u64::from(information.nNumberOfLinks))
}

/// Compares two paths after resolving them as far as possible. Existing files are
/// compared by canonical path; non-existent targets are compared by canonical
/// parent plus file name. This keeps a relative `--config` path protected even
/// when the write would create the file.
#[cfg(windows)]
fn path_comparison_key(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| match component {
            Component::Normal(segment) => {
                let lower = segment.to_string_lossy().to_lowercase();
                let trimmed = lower.trim_end_matches(['.', ' ']);
                if trimmed.is_empty() {
                    lower
                } else {
                    trimmed.to_string()
                }
            }
            _ => component.as_os_str().to_string_lossy().to_lowercase(),
        })
        .collect()
}

/// One form for names that a file system without upper and lower case can take for the same file.
/// macOS also takes `ſ` for `s`, `ß` for `ss` and the single character `ﬁ` for `fi`.
pub(super) fn folded(name: &str) -> String {
    let name: String = name.nfkc().collect();
    name.to_lowercase()
        .replace('ß', "ss")
        .replace('ſ', "s")
        .nfc()
        .collect()
}

/// One spelling for names that a server can take for the same file: composed characters, and a
/// normal space for every Unicode space. server-filesystem compares names like this.
pub(super) fn spelling(name: &str) -> String {
    name.nfc()
        .map(|c| match c {
            '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}' => ' ',
            c => c,
        })
        .collect()
}

fn disk_match_key(name: &str) -> String {
    let s = spelling(name);
    #[cfg(windows)]
    {
        let lower = s.to_lowercase();
        let trimmed = lower.trim_end_matches(['.', ' ']);
        if trimmed.is_empty() {
            lower
        } else {
            trimmed.to_string()
        }
    }
    #[cfg(not(windows))]
    {
        s
    }
}

/// The name in `folder` that a server can open for `segment`: `segment` itself, or if there is no
/// such file, the one with the same `spelling` (and on Windows, case/trailing dots or spaces).
fn name_on_disk(folder: &Path, segment: &OsStr) -> Result<OsString> {
    // Plain ASCII names need the lookup too: the Kelvin sign U+212A composes to `K`.
    if folder.join(segment).symlink_metadata().is_ok() {
        return Ok(segment.to_os_string());
    }
    let wanted = disk_match_key(&segment.to_string_lossy());
    let mut found = None;
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if disk_match_key(&name.to_string_lossy()) == wanted && found.replace(name).is_some() {
            return Err(MoatError::PolicyViolation(
                "Several files differ from this name only in the spelling of spaces or accents. Use the exact name.".to_string(),
            ));
        }
    }
    Ok(found.unwrap_or_else(|| segment.to_os_string()))
}

pub(super) fn same_file_or_path(a: &Path, b: &Path) -> bool {
    let normalized = |path| {
        absolute_normalized_path(path).map(|path| match path.to_str() {
            Some(text) => PathBuf::from(spelling(text)),
            None => path,
        })
    };
    match (normalized(a), normalized(b)) {
        #[cfg(windows)]
        (Some(a), Some(b)) => path_comparison_key(&a) == path_comparison_key(&b),
        #[cfg(target_os = "macos")]
        (Some(a), Some(b)) => folded(&a.to_string_lossy()) == folded(&b.to_string_lossy()),
        #[cfg(not(any(windows, target_os = "macos")))]
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

pub(super) fn absolute_normalized_path(path: &Path) -> Option<PathBuf> {
    if let Ok(canonical) = path.canonicalize() {
        return Some(canonical);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut cleaned = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    let mut cur: &Path = &cleaned;
    let mut tail = Vec::new();
    while !cur.as_os_str().is_empty() {
        if let Ok(canonical) = cur.canonicalize() {
            let mut resolved = canonical;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return Some(resolved);
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                cur = parent;
            }
            _ => break,
        }
    }
    None
}

/// True if a path segment looks like a DOS 8.3 short name: up to six characters, a tilde, digits,
/// and an optional extension of up to three characters (`PROGRA~1`, `RUNNER~1`, `MOAT~1.TOM`).
pub(super) fn has_dos_short_name_segment(path: &str) -> bool {
    path.split(['/', '\\']).any(|raw_segment| {
        let segment = raw_segment.trim_end_matches([' ', '.']);
        let Some(pos) = segment.rfind('~') else {
            return false;
        };
        let (stem, rest) = (&segment[..pos], &segment[pos + 1..]);
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        if stem.is_empty() || stem.chars().count() > 6 || digits == 0 {
            return false;
        }
        let tail = &rest[digits..];
        tail.is_empty()
            || (tail.starts_with('.')
                && tail.chars().count() <= 4
                && !tail[1..].contains(['.', '~']))
    })
}

pub(super) fn has_traversal_component(s: &str) -> bool {
    s == ".."
        || s.starts_with("../")
        || s.starts_with(r"..\")
        || s.ends_with("/..")
        || s.ends_with(r"\..")
        || s.contains("/../")
        || s.contains(r"\..\")
        || s.contains(r"/..\")
        || s.contains(r"\../")
}

/// Decodes `%XX` sequences until the string no longer changes (at most 4 rounds). Invalid
/// sequences are kept as they are.
pub(super) fn percent_decode_repeatedly(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..4 {
        if !current.contains('%') {
            break;
        }
        let bytes = current.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex_bytes = &bytes[i + 1..i + 3];
                if hex_bytes.iter().all(u8::is_ascii_hexdigit) {
                    if let Ok(hex) = std::str::from_utf8(hex_bytes) {
                        if let Ok(v) = u8::from_str_radix(hex, 16) {
                            out.push(v);
                            i += 3;
                            continue;
                        }
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        let next = String::from_utf8_lossy(&out).to_string();
        if next == current {
            break;
        }
        current = next;
    }
    current
}

pub(super) const FORBIDDEN_NT_PREFIXES: [&str; 9] = [
    "/??/",
    "/device/",
    "/global??/",
    "/globalroot/",
    "/dosdevices/",
    "/systemroot/",
    "/basenamedobjects/",
    "/arcname/",
    "/kernelobjects/",
];

fn strip_root_prefix<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    if let Ok(rest) = path.strip_prefix(root) {
        return Some(rest);
    }
    #[cfg(windows)]
    {
        let mut p_comps = path.components();
        for r_comp in root.components() {
            let p_comp = p_comps.next()?;
            if !p_comp
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&r_comp.as_os_str().to_string_lossy())
            {
                return None;
            }
        }
        Some(p_comps.as_path())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Rejects Windows UNC paths, NT Object Manager prefixes, illegal colons (ADS/drive-relative),
/// and null bytes without touching the filesystem. Safe for git pointer targets that legitimately
/// contain relative `..` segments.
pub(super) fn validate_no_unc_or_device(path_str: &str) -> Result<()> {
    let trimmed = path_str.trim();

    // 1. Prevent Windows UNC paths and NT Object Manager namespaces. Normalize
    //    separators first so mixed forms such as `\/?\C:\` are caught too.
    //    `//` covers `\\`, `\\?\`, `\\.\` and `//server/share`.
    let normalized_prefix = trimmed.replace('\\', "/").to_lowercase();
    if normalized_prefix.starts_with("//")
        || FORBIDDEN_NT_PREFIXES
            .iter()
            .any(|prefix| normalized_prefix.starts_with(prefix))
    {
        return Err(MoatError::PolicyViolation(
            "UNC network and device namespace paths are strictly prohibited".to_string(),
        ));
    }

    // 2. Prevent Alternate Data Streams and drive-relative paths (colon check)
    // Colon is ONLY permitted at index 1 for Windows drive letters followed by / or \ (e.g. "C:\")
    for (idx, ch) in trimmed.char_indices() {
        if ch == ':' {
            if idx != 1 {
                return Err(MoatError::PolicyViolation(format!(
                    "Illegal colon in path at position {}. Alternate Data Streams are prohibited.",
                    idx
                )));
            }
            let first_char = trimmed.chars().next().unwrap_or(' ');
            if !first_char.is_ascii_alphabetic() {
                return Err(MoatError::PolicyViolation(
                    "Colon is only permitted as Windows drive letter indicator (e.g. C:)"
                        .to_string(),
                ));
            }
            // Must be followed by / or \ (disallowing drive-relative C:foo)
            let third_char = trimmed.chars().nth(2);
            if third_char != Some('/') && third_char != Some('\\') {
                return Err(MoatError::PolicyViolation(
                    "Drive-relative paths without directory slash (e.g. C:foo) are prohibited"
                        .to_string(),
                ));
            }
        }
    }

    // 3. Prevent null byte injection
    if trimmed.contains('\0') {
        return Err(MoatError::PolicyViolation(
            "Null bytes in path are prohibited".to_string(),
        ));
    }

    Ok(())
}

pub fn validate_lexical_syntax(path_str: &str) -> Result<()> {
    let trimmed = path_str.trim();
    validate_no_unc_or_device(trimmed)?;

    // 4. Prevent DOS 8.3 short names (PROGRA~1, MOAT~1.TOM). Names that only contain a tilde,
    //    such as "com~example~app", are ordinary names.
    let decoded = percent_decode_repeatedly(trimmed);
    if has_dos_short_name_segment(trimmed) || has_dos_short_name_segment(&decoded) {
        return Err(MoatError::PolicyViolation(
            "DOS 8.3 short names containing '~' are prohibited".to_string(),
        ));
    }

    // 5. Prevent relative traversal components anywhere (start, middle, or end), also when
    //    they are percent-encoded (`%2e%2e/`, `..%2f`, `%252e%252e`).
    if has_traversal_component(trimmed) || has_traversal_component(&decoded) {
        return Err(MoatError::PolicyViolation(
            "Directory traversal sequence '..' is prohibited".to_string(),
        ));
    }

    // 6. Prevent Windows reserved device names across ALL path components. Split
    //    on both separators so Windows-style paths are checked on every platform.
    let reserved_devices = [
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "CONFIG$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "COM\u{b9}",
        "COM\u{b2}",
        "COM\u{b3}",
        "LPT\u{b9}",
        "LPT\u{b2}",
        "LPT\u{b3}",
    ];

    for segment in trimmed.split(['/', '\\']) {
        let seg_str = segment.trim();
        if seg_str.is_empty() {
            continue;
        }
        let base_name = seg_str
            .split('.')
            .next()
            .unwrap_or(seg_str)
            .trim()
            .to_uppercase();
        if reserved_devices.contains(&base_name.as_str()) {
            return Err(MoatError::PolicyViolation(format!(
                "Reserved device name '{}' is prohibited",
                seg_str
            )));
        }
    }

    Ok(())
}

/// True if `name` matches `pattern`, in which `*` stands for any characters.
fn matches_name(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn name_on_disk_matches_trailing_dots_and_spaces_under_verbatim_prefix() {
        let dir = std::env::temp_dir().join(format!("moat-name-on-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("foo.txt"), "x").unwrap();
        let verbatim = dir.canonicalize().unwrap();
        assert!(verbatim.to_string_lossy().starts_with(r"\\?\"));
        for alias in ["foo.txt.", "foo.txt ", "FOO.TXT.. "] {
            let found = name_on_disk(&verbatim, OsStr::new(alias)).unwrap();
            assert_eq!(found, OsStr::new("foo.txt"), "{alias:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

use similar::{ChangeTag, TextDiff};
use std::io;
use std::path::Path;

/// Renders a plain unified diff: each change with three lines around it, so that the prompt does
/// not cut the change out of a long file.
pub fn render_diff(old_content: &str, new_content: &str, file_name: &str) -> String {
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_millis(250))
        .diff_lines(old_content, new_content);
    let mut output = String::new();

    output.push_str(&format!("--- a/{}\n", file_name));
    output.push_str(&format!("+++ b/{}\n", file_name));

    for hunk in diff.unified_diff().iter_hunks() {
        output.push_str(&format!("{}\n", hunk.header()));
        for change in hunk.iter_changes() {
            let sign = match change.tag() {
                ChangeTag::Delete => "-",
                ChangeTag::Insert => "+",
                ChangeTag::Equal => " ",
            };
            output.push_str(&format!("{}{}", sign, change));
            if !change.as_str().is_some_and(|s| s.ends_with('\n')) {
                output.push('\n');
            }
        }
    }
    if old_content == new_content {
        output.push_str("(no changes)\n");
    }

    output
}

/// Renders an ANSI-colored unified diff (Green for insert, Red for delete, Bold Cyan for header)
pub fn render_colored_diff(old_content: &str, new_content: &str, file_name: &str) -> String {
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_millis(250))
        .diff_lines(old_content, new_content);
    let mut output = String::new();
    let safe_name = crate::display_safe(file_name, false);

    output.push_str(&format!("\x1b[1;36m--- a/{}\x1b[0m\n", safe_name));
    output.push_str(&format!("\x1b[1;36m+++ b/{}\x1b[0m\n", safe_name));

    for hunk in diff.unified_diff().iter_hunks() {
        output.push_str(&format!("{}\n", hunk.header()));
        for change in hunk.iter_changes() {
            let safe_change = crate::display_safe(&change.to_string(), true);
            let nl = if safe_change.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            match change.tag() {
                ChangeTag::Delete => {
                    output.push_str(&format!("\x1b[31m-{}{}\x1b[0m", safe_change, nl));
                }
                ChangeTag::Insert => {
                    output.push_str(&format!("\x1b[32m+{}{}\x1b[0m", safe_change, nl));
                }
                ChangeTag::Equal => {
                    output.push_str(&format!(" {}{}", safe_change, nl));
                }
            }
        }
    }
    if old_content == new_content {
        output.push_str("(no changes)\n");
    }

    output
}

/// Computes a unified diff for a target file on disk against new proposed content.
/// If the file does not exist, treats old content as empty (brand-new file).
/// Opens the file once so a symlink/FIFO swap between metadata and read cannot hang or OOM.
pub fn diff_for_file(path: &Path, new_content: &str) -> io::Result<String> {
    use std::io::Read;
    const MAX_DIFF_SIZE: u64 = 1024 * 1024; // 1 MB limit for interactive diffs

    if new_content.len() > MAX_DIFF_SIZE as usize {
        return Ok(format!(
            "[Large content payload ({} bytes) - diff preview omitted for performance]",
            new_content.len()
        ));
    }

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }

    let old_content = match options.open(path) {
        Ok(file) => {
            let meta = file.metadata()?;
            // Reading a pipe or a device can wait forever.
            if !meta.is_file() {
                return Ok("[Not a regular file - no diff preview]".to_string());
            }
            if meta.len() > MAX_DIFF_SIZE {
                return Ok(format!(
                    "[Large file modification ({} bytes) - diff preview omitted for performance]",
                    meta.len()
                ));
            }
            let mut buf = Vec::new();
            file.take(MAX_DIFF_SIZE + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_DIFF_SIZE {
                return Ok(format!(
                    "[Large file modification (>{} bytes) - diff preview omitted for performance]",
                    MAX_DIFF_SIZE
                ));
            }
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        }
        Err(e) => {
            // Directories and special files may return PermissionDenied or NotFound on Windows.
            if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
                return Ok("[Not a regular file - no diff preview]".to_string());
            }
            if e.kind() == io::ErrorKind::NotFound {
                String::new()
            } else {
                return Err(e);
            }
        }
    };
    let display_name = match (
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|f| f.to_str()),
        path.file_name().and_then(|f| f.to_str()),
    ) {
        (Some(parent), Some(file)) => format!("{parent}/{file}"),
        (_, Some(file)) => file.to_string(),
        _ => "file".to_string(),
    };
    // Without colors: the prompt shows control characters as "?".
    Ok(render_diff(&old_content, new_content, &display_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_plain_diff() {
        let old = "line1\nline2\n";
        let new = "line1\nline2_modified\nline3\n";
        let diff = render_diff(old, new, "test.txt");

        assert!(diff.contains("--- a/test.txt"));
        assert!(diff.contains("+++ b/test.txt"));
        assert!(diff.contains("-line2"));
        assert!(diff.contains("+line2_modified"));
        assert!(diff.contains("+line3"));
    }

    #[test]
    fn a_change_in_a_long_file_shows_only_its_surroundings() {
        let old: String = (1..=2000).map(|n| format!("line {n}\n")).collect();
        let new = old.replace("line 1000\n", "line changed\n");
        for diff in [
            render_diff(&old, &new, "a.txt"),
            render_colored_diff(&old, &new, "a.txt"),
        ] {
            assert!(diff.contains("-line 1000") && diff.contains("+line changed"));
            assert!(diff.contains(" line 997\n") && diff.contains(" line 1003\n"));
            assert!(!diff.contains("line 996\n") && diff.len() < 300, "{diff}");
            assert!(diff.contains("@@ -997,7 +997,7 @@"), "{diff}");
        }
        assert!(render_diff(&old, &old, "a.txt").contains("no changes"));
    }

    #[test]
    fn test_render_colored_diff() {
        let old = "hello\n";
        let new = "world\n";
        let diff = render_colored_diff(old, new, "greeting.txt");

        assert!(diff.contains("\x1b[1;36m--- a/greeting.txt\x1b[0m"));
        assert!(diff.contains("\x1b[31m-hello"));
        assert!(diff.contains("\x1b[32m+world"));
    }

    #[test]
    fn a_folder_or_device_has_no_preview() {
        let preview = diff_for_file(&std::env::temp_dir(), "x").unwrap();
        assert!(preview.contains("Not a regular file"), "{preview}");
    }

    #[test]
    fn test_diff_for_new_file() {
        let tmp = std::env::temp_dir().join(format!("moat_test_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&tmp);

        let diff = diff_for_file(&tmp, "new content\n").unwrap();
        assert!(diff.contains("+new content"));
    }

    #[test]
    fn test_diff_large_payload_safety() {
        let tmp = std::env::temp_dir().join(format!("moat_test_large_{}.txt", std::process::id()));
        let huge_content = "A".repeat(1024 * 1024 + 100);
        let diff = diff_for_file(&tmp, &huge_content).unwrap();
        assert!(diff.contains("Large content payload"));
    }
}

//! CLI regression tests for 0.8.0 (M5 audit query --strict, M6 repeatable --preset / --no-config / --hide-tool).
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mcp-moat-cli-h080-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let canonical = path.canonicalize().unwrap_or(path);
        let s = canonical.to_string_lossy();
        Self(PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s)))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn moat_bin() -> &'static str {
    env!("CARGO_BIN_EXE_moat")
}

#[test]
fn m5_audit_query_strict_rejects_malformed_line() {
    let dir = ScratchDir::new("m5strict");
    let log = dir.path().join("audit.jsonl");
    std::fs::write(&log, "{not-json\n").unwrap();

    let status = Command::new(moat_bin())
        .args(["audit", "query", "--strict"])
        .arg(&log)
        .output()
        .unwrap();
    assert!(
        !status.status.success(),
        "audit query --strict must fail on malformed line"
    );
}

#[test]
fn m6_cli_supports_no_config_hide_tool_and_repeatable_preset() {
    let dir = ScratchDir::new("m6cli");
    // Place a broken moat.toml in cwd to prove --no-config ignores it.
    std::fs::write(dir.path().join("moat.toml"), "unknown_broken_key = true\n").unwrap();

    let check = Command::new(moat_bin())
        .current_dir(dir.path())
        .args(["check", "--no-config"])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "check --no-config failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    let explain_hidden = Command::new(moat_bin())
        .current_dir(dir.path())
        .args([
            "explain",
            "--no-config",
            "--allow",
            &dir.path().to_string_lossy(),
            "--hide-tool",
            "read_file",
            "--json",
            "--tool",
            "read_file",
            "--args",
            &format!(r#"{{"path":"{}"}}"#, dir.path().join("a.txt").display())
                .replace('\\', "\\\\"),
        ])
        .output()
        .unwrap();
    assert!(
        explain_hidden.status.success(),
        "{}",
        String::from_utf8_lossy(&explain_hidden.stderr)
    );
    let hidden_json = String::from_utf8_lossy(&explain_hidden.stdout);
    assert!(hidden_json.contains("hidden_tool"), "{hidden_json}");

    // Repeatable --preset combines sqlite + memory tools.
    let explain_presets = Command::new(moat_bin())
        .current_dir(dir.path())
        .args([
            "explain",
            "--no-config",
            "--preset",
            "sqlite",
            "--preset",
            "memory",
            "--json",
            "--tool",
            "read_graph",
            "--args",
            "{}",
        ])
        .output()
        .unwrap();
    assert!(
        explain_presets.status.success(),
        "{}",
        String::from_utf8_lossy(&explain_presets.stderr)
    );
    let preset_json = String::from_utf8_lossy(&explain_presets.stdout);
    assert!(
        preset_json.contains(r#""decision":"ALLOW""#)
            || preset_json.contains(r#""decision": "ALLOW""#),
        "{preset_json}"
    );
}

#[cfg(unix)]
#[test]
fn h10_checkpoint_refuses_symlink_output() {
    let dir = ScratchDir::new("h10ckpt");
    let log = dir.path().join("audit.jsonl");
    let target = dir.path().join("real.ckpt");
    let link = dir.path().join("link.ckpt");
    std::fs::write(&log, "").unwrap();
    std::fs::write(&target, "keep").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let out = Command::new(moat_bin())
        .args(["audit", "checkpoint"])
        .arg(&log)
        .args(["-o"])
        .arg(&link)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
}

#[test]
fn every_example_of_the_template_can_be_used() {
    let dir = std::env::temp_dir().join(format!("moat-init-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let moat = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_moat"))
            .current_dir(&dir)
            .env("MOAT_AUDIT_KEY", "k".repeat(32))
            .args(args)
            .output()
            .unwrap()
    };
    assert!(moat(&["init"]).status.success());
    let text = std::fs::read_to_string(dir.join("moat.toml")).unwrap();
    let used: Vec<&str> = text
        .lines()
        .map(|line| match line.strip_prefix("# ") {
            Some(example) if example.contains(" = ") => example,
            _ => line,
        })
        .collect();
    std::fs::write(dir.join("moat.toml"), used.join("\n")).unwrap();
    let check = moat(&["check"]);
    assert!(check.status.success(), "{check:?}");

    // A checkpoint does not replace the log.
    let log = moat(&[
        "wrap",
        "--no-config",
        "--audit-log",
        "a.log",
        "--",
        env!("CARGO_BIN_EXE_moat"),
        "--version",
    ]);
    assert!(dir.join("a.log").exists(), "{log:?}");
    assert!(moat(&["audit", "checkpoint", "a.log", "-o", "c"])
        .status
        .success());
    assert!(moat(&["audit", "checkpoint", "a.log", "-o", "c"])
        .status
        .success());
    std::fs::write(dir.join("other"), "text").unwrap();
    assert!(!moat(&["audit", "checkpoint", "a.log", "-o", "other"])
        .status
        .success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explain_rejects_duplicate_json_keys_and_checkpoint_refuses_empty_file() {
    let dir = ScratchDir::new("bh081");
    let dup = Command::new(moat_bin())
        .args([
            "explain",
            "--no-config",
            "--allow",
            &dir.path().to_string_lossy(),
            "--tool",
            "read_file",
            "--args",
            r#"{"path":"/etc/passwd","path":"ok.txt"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        !dup.status.success(),
        "explain must reject duplicate JSON keys"
    );

    let bad_json = Command::new(moat_bin())
        .args([
            "explain",
            "--no-config",
            "--allow",
            &dir.path().to_string_lossy(),
            "--tool",
            "read_file",
            "--args",
            "{bad",
        ])
        .output()
        .unwrap();
    assert!(!bad_json.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_json.stderr);
    assert!(
        bad_stderr.contains("--args must be JSON"),
        "expected JSON syntax error, got: {bad_stderr}"
    );

    let empty = dir.path().join("existing-empty");
    std::fs::write(&empty, "").unwrap();
    let log = dir.path().join("audit.jsonl");
    let wrap = Command::new(moat_bin())
        .current_dir(dir.path())
        .env("MOAT_AUDIT_KEY", "k".repeat(32))
        .args([
            "wrap",
            "--no-config",
            "--audit-log",
            &log.to_string_lossy(),
            "--",
            moat_bin(),
            "--version",
        ])
        .output()
        .unwrap();
    assert!(wrap.status.success(), "{wrap:?}");
    let ckpt = Command::new(moat_bin())
        .env("MOAT_AUDIT_KEY", "k".repeat(32))
        .args([
            "audit",
            "checkpoint",
            &log.to_string_lossy(),
            "-o",
            &empty.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        !ckpt.status.success(),
        "checkpoint must refuse to overwrite existing empty file"
    );
}

#[test]
fn audit_query_and_verify_strip_ansi_escapes_from_error_output() {
    let dir = ScratchDir::new("c2ansi");
    let log = dir.path().join("audit.jsonl");
    std::fs::write(&log, "{\"\\u001b[31mboom\":1}\n").unwrap();

    for args in [vec!["audit", "query"], vec!["audit", "verify"]] {
        let out = Command::new(moat_bin())
            .args(&args)
            .arg(&log)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains('\x1b'), "{args:?} leaked ANSI: {stderr:?}");
    }
}

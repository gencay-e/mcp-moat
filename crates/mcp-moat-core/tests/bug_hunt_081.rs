//! Regression tests for Round 1 bug-hunt findings (0.8.1 candidates).
use mcp_moat_core::audit::{
    create_audit_checkpoint, verify_audit_log_with_checkpoint, verify_audit_log_with_options,
    AuditChain, AuditDirection, AuditVerificationStatus,
};
use mcp_moat_core::dlp::DlpEngine;
use mcp_moat_core::{
    parse_completion_request, Decision, PolicyConfig, PolicyEngine, TokenOptimizer, ToolCallParams,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mcp-moat-bh081-{label}-{}-{id}",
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

fn call(name: &str, args: Value) -> ToolCallParams {
    ToolCallParams {
        name: name.into(),
        arguments: Some(args),
    }
}

fn make_repo(dir: &Path, name: &str) -> PathBuf {
    let repo = dir.join(name);
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
    repo
}

fn git_engine(root: &Path, read_only: bool) -> PolicyEngine {
    let mut cfg = PolicyConfig {
        allowed_paths: vec![root.to_path_buf()],
        read_only,
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![root.to_path_buf()];
    cfg.read_only = read_only;
    PolicyEngine::new(cfg).unwrap()
}

fn outside_file() -> &'static str {
    if cfg!(windows) {
        r"C:\Windows\System32\drivers\etc\hosts"
    } else {
        "/etc/passwd"
    }
}

#[test]
fn prompts_get_blocks_executable_and_evident_paths_in_command_keys() {
    let dir = ScratchDir::new("prompts");
    let engine = PolicyEngine::new(PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    })
    .unwrap();
    let outside = outside_file();

    for args in [
        json!({"executable": "/bin/sh", "args": ["-c", "id"]}),
        json!({"script": outside}),
        json!({"program": outside}),
        json!({"input": outside}),
        json!({"args": [outside]}),
    ] {
        assert!(
            matches!(
                engine.evaluate_prompt_get(&call("p", args.clone())),
                Decision::Block(_)
            ),
            "{args}"
        );
    }

    for args in [
        json!({"script": "A movie scene"}),
        json!({"program": "12 week fitness"}),
        json!({"code": "rm -rf /"}),
    ] {
        assert_eq!(
            engine.evaluate_prompt_get(&call("p", args.clone())),
            Decision::Allow,
            "{args}"
        );
    }
}

#[test]
fn git_repo_and_repository_keys_are_extracted_and_checked() {
    let dir = ScratchDir::new("git-repo-key");
    let allowed = dir.path().join("allowed");
    std::fs::create_dir_all(&allowed).unwrap();
    let bad_repo = make_repo(&allowed, "escape_repo");
    std::fs::write(bad_repo.join(".git/commondir"), "../../outside/.git\n").unwrap();

    let mut cfg = PolicyConfig {
        allowed_paths: vec![allowed.clone()],
        blocked_files: vec!["blocked_repo".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![allowed.clone()];
    let engine = PolicyEngine::new(cfg).unwrap();

    let blocked = make_repo(&allowed, "blocked_repo");
    for (tool, key, path) in [
        ("git_status", "repo", &bad_repo),
        ("git_log", "repository", &bad_repo),
        ("git_status", "repo", &blocked),
    ] {
        let c = call(tool, json!({ key: path }));
        assert!(
            matches!(engine.evaluate_tool_call(&c), Decision::Block(_)),
            "{tool} {key}={path:?}"
        );
        assert!(
            !engine.extract_all_path_arguments(&c).is_empty(),
            "{tool} {key} must be extracted"
        );
    }
}

#[test]
fn completion_request_checks_combined_base_and_relative_argument() {
    let dir = ScratchDir::new("completion-merged");
    let repo = make_repo(dir.path(), "repo");
    std::fs::write(repo.join(".env"), "SECRET=1\n").unwrap();
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec![".env".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let engine = PolicyEngine::new(cfg).unwrap();

    let params = json!({
        "ref": {"type": "ref/prompt", "name": "git_diff"},
        "context": {"arguments": {"repo_path": repo}},
        "argument": {"name": "path", "value": ".env"}
    });
    let check = parse_completion_request(Some(&params)).unwrap();
    assert!(
        check
            .prompt_calls
            .iter()
            .any(|c| matches!(engine.evaluate_prompt_get(c), Decision::Block(_))),
        "combined repo_path + .env must be blocked"
    );

    // Overwrite protection remains intact.
    let overwrite = json!({
        "ref": {"type": "ref/prompt", "name": "p"},
        "context": {"arguments": {"path": outside_file()}},
        "argument": {"name": "path", "value": dir.path().join("ok.txt")}
    });
    let check2 = parse_completion_request(Some(&overwrite)).unwrap();
    assert!(check2
        .prompt_calls
        .iter()
        .any(|c| matches!(engine.evaluate_prompt_get(c), Decision::Block(_))));
}

#[test]
fn url_keys_decode_percent_encoding_sqlite_blocked_and_url_traversal() {
    let dir = ScratchDir::new("urls");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec!["*.pem".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("sqlite").unwrap();
    cfg.apply_preset("fetch").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    cfg.read_only = false;
    let engine = PolicyEngine::new(cfg).unwrap();

    let encoded_outside = if cfg!(windows) {
        "C%3a%2fWindows%2fSystem32%2fdrivers%2fetc%2fhosts"
    } else {
        "%2fetc%2fpasswd"
    };
    for (tool, args) in [
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": encoded_outside}),
        ),
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "file%3a%2f%2f%2fetc%2fpasswd"}),
        ),
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite:///%2e%2e/secret.db"}),
        ),
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite:///secrets.pem"}),
        ),
        (
            "fetch",
            json!({"url": "https://example.com/%2e%2e/%2e%2e/etc/passwd"}),
        ),
        (
            "fetch",
            json!({"url": "https://example.com/a/../../etc/passwd"}),
        ),
    ] {
        let d = engine.evaluate_tool_call(&call(tool, args.clone()));
        assert!(matches!(d, Decision::Block(_)), "{tool} {args}: {d:?}");
    }

    assert_eq!(
        engine.evaluate_tool_call(&call(
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite:///data.db"})
        )),
        Decision::Allow
    );
    assert_eq!(
        engine.evaluate_tool_call(&call("fetch", json!({"url": "https://example.com/a/../b"}))),
        Decision::Allow
    );
}

#[test]
fn memory_observations_with_bracketed_text_are_not_rejected_as_json() {
    let dir = ScratchDir::new("memory-obs");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("memory").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let engine = PolicyEngine::new(cfg).unwrap();

    let c = call(
        "create_entities",
        json!({"entities": [{"name": "app", "entityType": "note", "observations": ["[2026-01-01] Fixed \"login\" [v2]"]}]}),
    );
    assert!(
        matches!(engine.evaluate_tool_call(&c), Decision::AskOperator { .. }),
        "{:?}",
        engine.evaluate_tool_call(&c)
    );
}

#[test]
fn git_flags_nested_modes_switch_restore_pathspecs_and_alternates() {
    let dir = ScratchDir::new("git-policy");
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let repo = make_repo(&allowed, "repo");

    let mut cfg = PolicyConfig {
        allowed_paths: vec![allowed.clone()],
        blocked_files: vec![".env".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![allowed.clone()];
    let engine = PolicyEngine::new(cfg).unwrap();
    let ro_engine = git_engine(&allowed, true);

    for (tool, args) in [
        (
            "git_commit",
            json!({"repo_path": repo, "message": "x", "amend": true}),
        ),
        (
            "git_commit",
            json!({"repo_path": repo, "message": "x", "noVerify": true}),
        ),
        (
            "git_add",
            json!({"repo_path": repo, "files": ["."], "force": true}),
        ),
        (
            "git_create_branch",
            json!({"repo_path": repo, "branch_name": "b", "force": true}),
        ),
        (
            "git_branch",
            json!({"repo_path": repo, "options": {"delete": true}}),
        ),
        (
            "git_switch",
            json!({"repo_path": repo, "branch_name": "main"}),
        ),
        (
            "git_restore",
            json!({"repo_path": repo, "files": ["a.txt"]}),
        ),
    ] {
        let d = engine.evaluate_tool_call(&call(tool, args.clone()));
        assert!(
            matches!(d, Decision::AskOperator { .. }),
            "{tool} {args}: {d:?}"
        );
        let ro = ro_engine.evaluate_tool_call(&call(tool, args.clone()));
        assert!(matches!(ro, Decision::Block(_)), "ro {tool} {args}: {ro:?}");
    }

    for args in [
        json!({"repo_path": repo, "target": ":(attr:text).env"}),
        json!({"repo_path": repo, "base_branch": "HEAD:.env"}),
    ] {
        let d = engine.evaluate_tool_call(&call("git_diff", args.clone()));
        assert!(matches!(d, Decision::Block(_)), "{args}: {d:?}");
    }

    // `.git/objects/info/alternates` pointing outside allowed roots must be blocked.
    let alt_repo = make_repo(&allowed, "alt_repo");
    std::fs::create_dir_all(alt_repo.join(".git/objects/info")).unwrap();
    std::fs::write(
        alt_repo.join(".git/objects/info/alternates"),
        format!("{}\n", outside.display()),
    )
    .unwrap();
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": alt_repo}))),
        Decision::Block(_)
    ));

    #[cfg(unix)]
    {
        let sym_repo = make_repo(&allowed, "sym_repo");
        let cfg_file = allowed.join("plain_cfg.txt");
        std::fs::write(&cfg_file, "").unwrap();
        std::os::unix::fs::symlink(&cfg_file, sym_repo.join(".git/config")).unwrap();
        assert!(matches!(
            engine.evaluate_tool_call(&call("git_status", json!({"repo_path": sym_repo}))),
            Decision::Block(_)
        ));
    }
}

#[test]
fn command_matching_shell_args_root_norm_single_token_dry_run_and_pwsh_segments() {
    let dir = ScratchDir::new("cmds");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let engine = PolicyEngine::new(cfg).unwrap();

    for args in [
        json!({"shell": "pwsh", "args": ["-enc", "AAAA"]}),
        json!({"shell": "rm", "args": ["-rf", "/"]}),
        json!({"command": "rm -rf /./."}),
        json!({"command": "rm -rf /./*"}),
        json!({"command": "rm -rf /../.."}),
        json!({"command": "rm -rf /tmp/.."}),
        json!({"command": "sudo mkfs.ext4 /dev/sda"}),
        json!({"command": "find . -exec mkfs {} ;"}),
        json!({"command": "powershell -NoProfile -enc AAAA"}),
        json!({"command": "echo ok; pwsh -e AAAA"}),
    ] {
        let d = engine.evaluate_tool_call(&call("run", args.clone()));
        assert!(matches!(d, Decision::Block(_)), "{args}: {d:?}");
    }

    let d = engine.evaluate_tool_call(&call("run", json!({"command": "git clean -n -f"})));
    assert!(
        matches!(d, Decision::AskOperator { .. }),
        "git clean -n -f: {d:?}"
    );
}

#[test]
fn run_async_tests_is_not_treated_as_whole_folder_sync() {
    let dir = ScratchDir::new("sync");
    std::fs::write(dir.path().join(".env"), "KEY=VAL\n").unwrap();
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec![".env".into()],
        custom_modifying_tools: vec!["run_async_tests".into(), "sync_dir".into()],
        custom_always_allow_tools: vec!["run_async_tests".into(), "sync_dir".into()],
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(cfg).unwrap();

    assert!(
        !matches!(
            engine.evaluate_tool_call(&call("run_async_tests", json!({"directory": dir.path()}))),
            Decision::Block(_)
        ),
        "run_async_tests must not be blocked by blocked_files in the directory"
    );
    assert!(matches!(
        engine.evaluate_tool_call(&call("sync_dir", json!({"directory": dir.path()}))),
        Decision::Block(_)
    ));
}

#[test]
fn dlp_redacts_shadowed_duplicate_keys_and_crlf_escaped_pem() {
    let dlp = DlpEngine::new();
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    let dup = format!(r#"{{"x":"{secret}","x":"ok"}}"#);
    let (masked, count) = dlp.sanitize_line(&dup);
    assert!(!masked.contains(&secret), "{masked}");
    assert!(count >= 1, "{masked}");

    let pem = r"-----BEGIN RSA PRIVATE KEY-----\r\nMIIEowIBAAKCAQEAqIjP5x1cbnKW\r\n";
    let (masked_pem, pem_count) = dlp.sanitize_text(pem);
    assert!(
        pem_count >= 1 && !masked_pem.contains("MIIE"),
        "{masked_pem}"
    );
}

#[test]
fn token_optimizer_caps_both_item_text_fields_and_nested_structured_content() {
    let policy = PolicyEngine::new(PolicyConfig {
        max_output_bytes: Some(50),
        ..PolicyConfig::default()
    })
    .unwrap();

    let dual = json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {"content": [{"type": "resource", "text": "ok", "resource": {"uri": "file:///a", "text": "z".repeat(5000)}}]}
    });
    let (out, stats) = TokenOptimizer::optimize_line(&dual.to_string(), &policy);
    assert!(
        stats.outputs_truncated >= 1 && out.len() < 700,
        "{}",
        out.len()
    );

    let mut nested = serde_json::Map::new();
    for i in 0..80 {
        let mut inner = serde_json::Map::new();
        for j in 0..80 {
            inner.insert(format!("k{j}"), json!("v".repeat(60)));
        }
        nested.insert(format!("o{i}"), Value::Object(inner));
    }
    nested.insert("x".repeat(10_000), json!("big"));
    let huge =
        json!({"jsonrpc": "2.0", "id": 2, "result": {"structuredContent": Value::Object(nested)}});
    let (out2, stats2) = TokenOptimizer::optimize_line(&huge.to_string(), &policy);
    assert!(
        stats2.outputs_truncated >= 1 && out2.len() < 2000,
        "{}",
        out2.len()
    );
}

#[test]
fn audit_rejects_unknown_nested_fields_and_bogus_hash_algorithm() {
    let key = b"test-audit-key-081";
    let mut chain = AuditChain::with_key("s1", Some(key.to_vec()));
    let event = chain.create_event(
        "100Z".into(),
        AuditDirection::Inbound,
        "tools/call".into(),
        Some("read_file".into()),
        None,
        Some(mcp_moat_core::AuditDecision::Block {
            reason: "no".into(),
        }),
        None,
        None,
        None,
    );
    let valid_line = serde_json::to_string(&event).unwrap();
    let valid_log = format!("{valid_line}\n");
    let checkpoint = create_audit_checkpoint(valid_log.as_bytes(), key, "101Z".into()).unwrap();

    // Unknown field inside AuditDecision::Block
    let bad_decision = valid_line.replacen(r#""reason":"no""#, r#""reason":"no","extra":1"#, 1);
    let r = verify_audit_log_with_options(format!("{bad_decision}\n").as_bytes(), Some(key), false)
        .unwrap();
    assert_eq!(r.status, AuditVerificationStatus::Tampered);

    // Unknown hash_algorithm
    let bad_alg = valid_line.replacen("hmac-sha256", "bogus", 1);
    let r2 =
        verify_audit_log_with_options(format!("{bad_alg}\n").as_bytes(), Some(key), false).unwrap();
    assert_eq!(r2.status, AuditVerificationStatus::Tampered);

    // Unknown field inside CheckpointSession
    let mut cp_val: Value = serde_json::to_value(&checkpoint).unwrap();
    cp_val["sessions"][0]["extra"] = json!(true);
    assert!(serde_json::from_value::<mcp_moat_core::AuditCheckpoint>(cp_val).is_err());

    assert_eq!(
        verify_audit_log_with_checkpoint(valid_log.as_bytes(), key, false, &checkpoint)
            .unwrap()
            .status,
        AuditVerificationStatus::Valid
    );
}

#[test]
fn round2_command_bypasses_and_dry_run_flags() {
    let dir = ScratchDir::new("cmds-r2");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let engine = PolicyEngine::new(cfg).unwrap();

    for args in [
        // Multiple shell keys differing only by case.
        json!({"shell": "bash", "SHELL": "rm", "args": ["-rf", "/"]}),
        // Built-in PowerShell full-text check (reverted strict 0.8.0 behavior).
        json!({"command": "pwsh >/dev/null -enc AAAA"}),
        json!({"command": "pwsh $EMPTY -enc AAAA"}),
        json!({"command": "pwsh $(true) -enc AAAA"}),
        json!({"command": "pwsh $(echo a; echo b) -enc AAAA"}),
        json!({"command": "powershell.exe -NoProfile $x -en AAAA"}),
        json!({"command": r"pwsh `echo a; echo b` -en\c AAAA"}),
        json!({"command": "pwsh $(case x in x) echo y;; esac) -enc AAAA"}),
        json!({"command": "pwsh.exe (1; 2) -enc AAAA"}),
        // Single-token blocked commands anywhere in pipeline (reverted strict 0.8.0 behavior).
        json!({"command": "FOO=1 mkfs /dev/sda"}),
        json!({"command": "env -S mkfs"}),
        json!({"command": "exec -a fake mkfs /dev/sda"}),
        json!({"command": "bash -o pipefail mkfs"}),
        json!({"command": "timeout --kill-after 5 10 mkfs"}),
        json!({"command": "sudo --user root mkfs"}),
        json!({"command": "env --unset FOO mkfs"}),
        json!({"command": "setsid mkfs /dev/sda"}),
        json!({"command": "busybox mkfs /dev/sda"}),
        json!({"command": "find . -ok mkfs {} ;"}),
        json!({"command": "if true; then mkfs /dev/sda; fi"}),
        json!({"command": "{ mkfs /dev/sda; }"}),
        json!({"command": "pkexec mkfs /dev/sda"}),
        json!({"command": "flock /tmp/l mkfs /dev/sda"}),
        json!({"command": "wsl mkfs"}),
        // git clean dry-run bypasses and fail-closed unknown/abbreviated/global flags.
        json!({"command": "git clean -n --no-dry-run -fdx"}),
        json!({"command": "git clean --no-dry-run -n -fdx"}),
        json!({"command": "git clean -n --no-d -fdx"}),
        json!({"command": "git clean -e -n -fdx"}),
        json!({"command": "git clean -en -fdx"}),
        json!({"command": "git clean -fe -n -dx"}),
        json!({"command": "git clean --exc -n -fdx"}),
        json!({"command": "git clean --e -n -fdx"}),
        json!({"command": "git clean -n --unknown -fdx"}),
        json!({"command": "git -C -n clean -fdx"}),
        json!({"command": "git -C repo clean -n -fdx"}),
    ] {
        let d = engine.evaluate_tool_call(&call("run", args.clone()));
        assert!(matches!(d, Decision::Block(_)), "{args}: {d:?}");
    }

    for cmd in [
        "git clean -n -fdx",
        "git clean --dry-run -fdx",
        "git clean -fdxn",
    ] {
        let d = engine.evaluate_tool_call(&call("run", json!({"command": cmd})));
        assert!(matches!(d, Decision::AskOperator { .. }), "{cmd}: {d:?}");
    }
}

#[test]
fn round2_git_alternates_nested_modes_clone_urls_and_prompt_decoded_refs() {
    let dir = ScratchDir::new("git-r2");
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let mut cfg = PolicyConfig {
        allowed_paths: vec![allowed.clone()],
        blocked_files: vec![".env".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![allowed.clone()];
    let engine = PolicyEngine::new(cfg).unwrap();

    // Padded alternates file (> 8192 bytes) hiding an outside path must fail closed.
    let padded_repo = make_repo(&allowed, "padded_alt");
    std::fs::create_dir_all(padded_repo.join(".git/objects/info")).unwrap();
    let padding = "#".repeat(8200);
    std::fs::write(
        padded_repo.join(".git/objects/info/alternates"),
        format!("{padding}\n{}\n", outside.display()),
    )
    .unwrap();
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": padded_repo}))),
        Decision::Block(_)
    ));

    // Chained depth-2 alternates pointing outside must fail closed.
    let mid_objects = allowed.join("mid_objects");
    std::fs::create_dir_all(mid_objects.join("info")).unwrap();
    std::fs::write(
        mid_objects.join("info/alternates"),
        format!("{}\n", outside.display()),
    )
    .unwrap();
    let chained_repo = make_repo(&allowed, "chained_alt");
    std::fs::create_dir_all(chained_repo.join(".git/objects/info")).unwrap();
    std::fs::write(
        chained_repo.join(".git/objects/info/alternates"),
        format!("{}\n", mid_objects.display()),
    )
    .unwrap();
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": chained_repo}))),
        Decision::Block(_)
    ));

    // 5-level alternate DAG with 50 duplicate edges per level inside `allowed` must not hang.
    let dag_root = allowed.join("dag");
    for i in 0..=4 {
        std::fs::create_dir_all(dag_root.join(format!("d{i}/info"))).unwrap();
    }
    for i in 0..4 {
        let next = dag_root.join(format!("d{}", i + 1));
        let lines = vec![next.display().to_string(); 50].join("\n");
        std::fs::write(dag_root.join(format!("d{i}/info/alternates")), lines).unwrap();
    }
    let dag_repo = make_repo(&allowed, "dag_repo");
    std::fs::create_dir_all(dag_repo.join(".git/objects/info")).unwrap();
    std::fs::write(
        dag_repo.join(".git/objects/info/alternates"),
        format!("{}\n", dag_root.join("d0").display()),
    )
    .unwrap();
    let dag_d = engine.evaluate_tool_call(&call("git_status", json!({"repo_path": dag_repo})));
    assert!(!matches!(dag_d, Decision::Block(_)), "{dag_d:?}");

    // Array-in-array mutating option in git_branch.
    let repo = make_repo(&allowed, "repo");
    assert!(engine.is_git_change_call(&call(
        "git_branch",
        json!({"repo_path": repo, "options": [[{"delete": true}]]})
    )));

    // git_clone accepts remote URLs in `repository` (including with relative target paths),
    // still blocks local outside paths and `..` host.
    let clone_ok = engine.evaluate_tool_call(&call(
        "git_clone",
        json!({"repository": "https://github.com/org/repo.git", "path": allowed.join("cloned")}),
    ));
    assert!(!matches!(clone_ok, Decision::Block(_)), "{clone_ok:?}");
    let clone_rel_call = call(
        "git_clone",
        json!({"repository": "https://github.com/org/repo.git", "path": "cloned"}),
    );
    let extracted_rel = engine.extract_all_path_arguments(&clone_rel_call);
    assert!(
        extracted_rel.iter().any(|p| p == "cloned"),
        "{extracted_rel:?}"
    );
    assert!(
        !extracted_rel
            .iter()
            .any(|p| p == "https://github.com/org/repo.git/cloned"),
        "{extracted_rel:?}"
    );
    let cwd_engine = git_engine(&std::env::current_dir().unwrap(), false);
    let clone_rel_ok = cwd_engine.evaluate_tool_call(&clone_rel_call);
    assert!(
        !matches!(clone_rel_ok, Decision::Block(_)),
        "{clone_rel_ok:?}"
    );
    let status_outside =
        engine.evaluate_tool_call(&call("git_status", json!({"repository": outside})));
    assert!(
        matches!(status_outside, Decision::Block(_)),
        "{status_outside:?}"
    );
    let clone_dotdot = engine.evaluate_tool_call(&call(
        "git_clone",
        json!({"repository": "https://../.env", "path": allowed.join("cloned2")}),
    ));
    assert!(
        matches!(clone_dotdot, Decision::Block(_)),
        "{clone_dotdot:?}"
    );

    // HEAD::(attr:text).env must resolve to `.env` and be blocked.
    let ref_magic = engine.evaluate_tool_call(&call(
        "git_diff",
        json!({"repo_path": repo, "target": "HEAD::(attr:text).env"}),
    ));
    assert!(matches!(ref_magic, Decision::Block(_)), "{ref_magic:?}");

    // prompts/get must also extract git ref paths from JSON-decoded arguments.
    let prompt_d = engine.evaluate_prompt_get(&call(
        "git_diff",
        json!({"repo_path": repo, "target": "[\"HEAD:.env\"]"}),
    ));
    assert!(matches!(prompt_d, Decision::Block(_)), "{prompt_d:?}");
}

#[test]
fn round2_url_db_percent_encoding_dotdot_authority_and_acronym_sync() {
    let dir = ScratchDir::new("urls-r2");
    std::fs::write(dir.path().join(".env"), "KEY=VAL\n").unwrap();
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec!["*.pem".into(), ".env".into()],
        custom_modifying_tools: vec!["SYNCFiles".into()],
        custom_always_allow_tools: vec!["SYNCFiles".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("sqlite").unwrap();
    cfg.apply_preset("fetch").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    cfg.read_only = false;
    let engine = PolicyEngine::new(cfg).unwrap();

    for (tool, args) in [
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite%3a%2f%2f%2f%2fetc%2fpasswd"}),
        ),
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite%3a%2f%2f%2fC%3a%2fWindows%2fSystem32%2fdrivers%2fetc%2fhosts"}),
        ),
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite%3a%2f%2f%2fsecrets.pem"}),
        ),
        (
            "read_query",
            json!({"query": "SELECT 1", "database_url": "sqlite:///secrets.pem%3fmode=ro"}),
        ),
        ("fetch", json!({"url": "https://..:443/.env"})),
        ("fetch", json!({"url": "https://user@..:443/.env"})),
        ("fetch", json!({"url": "https://..?.env"})),
        ("SYNCFiles", json!({"directory": dir.path()})),
    ] {
        let d = engine.evaluate_tool_call(&call(tool, args.clone()));
        assert!(matches!(d, Decision::Block(_)), "{tool} {args}: {d:?}");
    }
}

#[test]
fn cycle2_core_commands_git_paths_env_and_json_depth() {
    let dir = ScratchDir::new("c2-core");
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let repo = make_repo(&allowed, "repo");

    // Custom `blocked_commands = ["git clean -n"]` must NOT be skipped by dry-run allowlist.
    let clean_n_engine = PolicyEngine::new(PolicyConfig {
        allowed_paths: vec![allowed.clone()],
        blocked_commands: vec!["git clean -n".into(), "rm -rf C:\\".into()],
        ..PolicyConfig::default()
    })
    .unwrap();
    assert!(matches!(
        clean_n_engine.evaluate_tool_call(&call("run", json!({"command": "git clean -n -f"}))),
        Decision::Block(_)
    ));
    for root_cmd in [
        r"rm -rf C:\\",
        r"rm -rf C:\*",
        r"rm -rf C:\foo\..",
        r"rm -rf C:/**",
    ] {
        assert!(
            matches!(
                clean_n_engine.evaluate_tool_call(&call("run", json!({"command": root_cmd}))),
                Decision::Block(_)
            ),
            "{root_cmd}"
        );
    }
    assert!(matches!(
        clean_n_engine.evaluate_tool_call(&call("run", json!({"command": r"rm -rf C:\tmp\build"}))),
        Decision::AskOperator { .. }
    ));

    // Default rules: Windows drive prefix must not disable backslash deobfuscation inside quotes,
    // and `/**` / `/./**` must normalize to `/`.
    let mut cfg = PolicyConfig {
        allowed_paths: vec![allowed.clone()],
        blocked_files: vec![".env".into(), "secrets.db".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.apply_preset("fetch").unwrap();
    cfg.allowed_paths = vec![allowed.clone()];
    cfg.read_only = false;
    let engine = PolicyEngine::new(cfg.clone()).unwrap();
    let ro_engine = git_engine(&allowed, true);

    for cmd in [
        r#"C:\Git\bin\sh.exe -c "r\m -r\f /""#,
        r#"C:\Git\bin\bash.exe -c "m\kfs /dev/sda""#,
        "rm -rf /**",
        "rm -rf /./**",
    ] {
        assert!(
            matches!(
                engine.evaluate_tool_call(&call("run", json!({"command": cmd}))),
                Decision::Block(_)
            ),
            "{cmd}"
        );
    }

    // verify_pointer_target rejects UNC/NT pointers before canonicalize().
    let unc_repo = make_repo(&allowed, "unc_repo");
    std::fs::write(
        unc_repo.join(".git/commondir"),
        r"\\attacker.example\share\gitdir",
    )
    .unwrap();
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": unc_repo}))),
        Decision::Block(_)
    ));

    // >256 duplicate lines pointing to one allowed alternate dir must succeed without blocking.
    let single_alt = allowed.join("single_alt_obj");
    std::fs::create_dir_all(&single_alt).unwrap();
    let dup_alt_repo = make_repo(&allowed, "dup_alt");
    std::fs::create_dir_all(dup_alt_repo.join(".git/objects/info")).unwrap();
    let dup_lines = vec!["../../../single_alt_obj"; 300].join("\n");
    std::fs::write(dup_alt_repo.join(".git/objects/info/alternates"), dup_lines).unwrap();
    assert!(!matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": dup_alt_repo}))),
        Decision::Block(_)
    ));

    // git_mode_single: non-string mode/action and containers under PROSE_KEYS must be Change.
    for (tool, args) in [
        ("git_branch", json!({"repo_path": repo, "mode": ["delete"]})),
        (
            "git_remote",
            json!({"repo_path": repo, "action": {"value": "delete"}}),
        ),
        (
            "git_branch",
            json!({"repo_path": repo, "message": {"delete": true}}),
        ),
        (
            "git_log",
            json!({"repo_path": repo, "content": ["--output=/pwned"]}),
        ),
    ] {
        assert!(
            engine.is_git_change_call(&call(tool, args.clone())),
            "{tool} {args}"
        );
        assert!(
            matches!(
                engine.evaluate_tool_call(&call(tool, args.clone())),
                Decision::AskOperator { .. }
            ),
            "{tool} {args}"
        );
        assert!(
            matches!(
                ro_engine.evaluate_tool_call(&call(tool, args.clone())),
                Decision::Block(_)
            ),
            "ro {tool} {args}"
        );
    }

    // Nested git ref keys must honor blocked_files.
    for args in [
        json!({"repo_path": repo, "options": {"target": "HEAD:.env"}}),
        json!({"repo_path": repo, "items": [{"revision": "./.env"}]}),
    ] {
        assert!(
            matches!(
                engine.evaluate_tool_call(&call("git_show", args.clone())),
                Decision::Block(_)
            ),
            "{args}"
        );
    }
    // Remote URL in git_clone repository must not be used as local base for target.
    let clone_target_call = call(
        "git_clone",
        json!({"repository": "https://github.com/org/repo.git", "target": "./a.txt"}),
    );
    let clone_paths = engine.extract_all_path_arguments(&clone_target_call);
    assert!(
        !clone_paths
            .iter()
            .any(|p| p.contains("github.com/org/repo.git/")),
        "{clone_paths:?}"
    );

    // prompts/get must enforce blocked_files on sqlite:/// database_url.
    assert!(matches!(
        engine.evaluate_prompt_get(&call("p", json!({"database_url": "sqlite:///secrets.db"}))),
        Decision::Block(_)
    ));
    // fetch URL containing sqlite:/// inside query string must NOT false-block.
    assert_eq!(
        engine.evaluate_tool_call(&call(
            "fetch",
            json!({"url": "https://example.com/search?q=sqlite:///secrets.db"})
        )),
        Decision::Allow
    );

    // decode_json_strings must fail closed when total nesting exceeds 128 levels.
    let mut inner = "\"x\"".to_string();
    for _ in 0..7 {
        let wrapped = format!("{}{inner}{}", "[".repeat(25), "]".repeat(25));
        inner = serde_json::to_string(&wrapped).unwrap();
    }
    let deep_payload: Value = serde_json::from_str(&inner).unwrap();
    assert!(matches!(
        engine.evaluate_tool_call(&call("read_file", json!({"data": deep_payload}))),
        Decision::Block(_)
    ));

    // NT Object Manager prefixes under unknown argument keys must be caught.
    for args in [
        json!({"document": r"\??\C:\Windows\win.ini"}),
        json!({"image": "/GLOBALROOT/Device/HarddiskVolume1/secret"}),
    ] {
        assert!(
            matches!(
                engine.evaluate_tool_call(&call("custom_tool", args.clone())),
                Decision::Block(_)
            ),
            "{args}"
        );
    }

    // `%+0` must not decode as NUL byte.
    let benign_pct = allowed.join("file%+0.txt");
    let valid_res = engine.validate_path_secure(&benign_pct.to_string_lossy());
    assert!(valid_res.is_ok(), "{valid_res:?}");

    // child_env must scrub LD_* and GIT_SSH*.
    let filtered = mcp_moat_core::child_env::filter_environment(
        [
            ("LD_PROFILE".into(), "1".into()),
            ("GIT_SSH_VARIANT".into(), "ssh".into()),
            ("NORMAL_VAR".into(), "ok".into()),
        ],
        &PolicyConfig::default(),
    );
    let kept: Vec<String> = filtered
        .into_iter()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert_eq!(kept, vec!["NORMAL_VAR"]);
}

#[test]
fn cycle2_dlp_token_audit_and_codegen_regressions() {
    let dlp = DlpEngine::new();
    for (label, sample, leaked) in [
        (
            "json_escaped_pw",
            r#"{\"password\": \"abc\/hunter2hunter2\"}"#,
            "hunter2hunter2",
        ),
        (
            "json_escaped_aws",
            r#"{\"AWS_SECRET_ACCESS_KEY\": \"wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY\"}"#,
            "K7MDENG",
        ),
        (
            "json_escaped_conn",
            r#"postgres:\/\/user:S3cretPw99@db\/x"#,
            "S3cretPw99",
        ),
        (
            "quoted_escaped_quote",
            r#"password = "abc\"def12345""#,
            "def12345",
        ),
        (
            "truncated_pem",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAqIjP5x1cbnKW...",
            "MIIEowIBAAKCAQEA",
        ),
        (
            "auth_tokens_numeric",
            r#"{"auth_tokens":"1234567890"}"#,
            "1234567890",
        ),
        (
            "nested_secret_array",
            r#"{"tokens":[["rawSecretValue99"]]}"#,
            "rawSecretValue99",
        ),
        (
            "unclosed_dollar_brace",
            "DB_PASSWORD=${hunter22",
            "hunter22",
        ),
        (
            "unclosed_dollar_paren",
            "DB_PASSWORD=$(hunter22",
            "hunter22",
        ),
        (
            "brace_trailing_secret",
            "DB_PASSWORD=${x}S3cretPass99",
            "S3cretPass99",
        ),
        (
            "double_brace_trailing_secret",
            "DB_PASSWORD=${x}}S3cretPass99",
            "S3cretPass99",
        ),
        (
            "unclosed_default_secret",
            "DB_PASSWORD=${a:-S3cretPass99",
            "S3cretPass99",
        ),
        (
            "paren_trailing_secret",
            "DB_PASSWORD=$(x)S3cretPass99",
            "S3cretPass99",
        ),
    ] {
        let (masked, count) = dlp.sanitize_line(sample);
        assert!(
            count >= 1 && !masked.contains(leaked),
            "{label}: count={count}, masked={masked}"
        );
    }

    // TokenOptimizer::optimize_line must re-serialize duplicate `"result"` even when final is null.
    let policy = PolicyEngine::new(PolicyConfig {
        hidden_tools: vec!["hidden".into()],
        ..PolicyConfig::default()
    })
    .unwrap();
    let dup_res =
        r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"hidden"}]},"result":null}"#;
    let (opt, _) = TokenOptimizer::optimize_line(dup_res, &policy);
    assert!(!opt.contains("hidden"), "{opt}");

    // Audit: reject uppercase / `+` hex, reject >16 MiB lines, strip ANSI from error_message.
    let key = b"cycle2-audit-key";
    let mut chain = AuditChain::with_key("s1", Some(key.to_vec()));
    let ev = chain.create_event(
        "100Z".into(),
        AuditDirection::Inbound,
        "tools/call".into(),
        Some("read_file".into()),
        None,
        None,
        None,
        None,
        None,
    );
    let line = serde_json::to_string(&ev).unwrap();
    let upper_hash = ev.entry_hash.to_ascii_uppercase();
    let upper_line = line.replace(&ev.entry_hash, &upper_hash);
    assert_eq!(
        verify_audit_log_with_options(format!("{upper_line}\n").as_bytes(), Some(key), false)
            .unwrap()
            .status,
        AuditVerificationStatus::Tampered
    );
    let ckpt = create_audit_checkpoint(format!("{line}\n").as_bytes(), key, "101Z".into()).unwrap();
    let mut bad_ckpt = ckpt.clone();
    bad_ckpt.signature = bad_ckpt.signature.to_ascii_uppercase();
    assert_eq!(
        verify_audit_log_with_checkpoint(format!("{line}\n").as_bytes(), key, false, &bad_ckpt)
            .unwrap()
            .status,
        AuditVerificationStatus::Tampered
    );
    let ansi_line = "{\"\\u001b[31mevil\":1}\n";
    let ansi_report = verify_audit_log_with_options(ansi_line.as_bytes(), None, false).unwrap();
    assert_eq!(ansi_report.status, AuditVerificationStatus::Tampered);
    assert!(
        !ansi_report
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains('\x1b'),
        "{:?}",
        ansi_report.error_message
    );
    let mut big_line = vec![b'x'; mcp_moat_core::audit::MAX_AUDIT_LINE_BYTES + 16];
    big_line.push(b'\n');
    assert_eq!(
        verify_audit_log_with_options(big_line.as_slice(), None, false)
            .unwrap()
            .status,
        AuditVerificationStatus::Tampered
    );

    // Codegen CompactMarkdown must escape `<script>` in tool and parameter names.
    let tools = json!({
        "tools": [{
            "name": "run<script>",
            "description": "ok",
            "inputSchema": {
                "type": "object",
                "properties": { "arg<b>": { "type": "string" } }
            }
        }]
    });
    let md = mcp_moat_core::codegen::render(
        &tools,
        &policy,
        mcp_moat_core::codegen::CodegenFormat::CompactMarkdown,
    )
    .unwrap()
    .output;
    assert!(!md.contains("<script>") && !md.contains("<b>"), "{md}");
    assert!(
        md.contains("&lt;script&gt;") && md.contains("&lt;b&gt;"),
        "{md}"
    );
}

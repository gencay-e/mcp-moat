//! Regression tests for 0.8.0 security and correctness hardening.
use mcp_moat_core::child_env::filter_environment;
use mcp_moat_core::codegen::CodegenFormat;
use mcp_moat_core::dlp::DlpEngine;
use mcp_moat_core::{Decision, PolicyConfig, PolicyEngine, TokenOptimizer, ToolCallParams};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("mcp-moat-h080-{label}-{}-{id}", std::process::id()));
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

fn git_engine(root: &Path) -> PolicyEngine {
    let mut cfg = PolicyConfig {
        allowed_paths: vec![root.to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![root.to_path_buf()];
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
fn c1_git_calls_without_repo_path_fail_closed_when_cwd_outside() {
    let dir = ScratchDir::new("c1");
    let repo = make_repo(dir.path(), "repo");
    let engine = git_engine(dir.path());

    for (tool, args, expected_rule) in [
        ("git_status", json!({}), "git_directory"),
        ("git_log", json!({"max_count": 5}), "git_directory"),
        ("git_add", json!({"files": ["a.txt"]}), "path_jail"),
    ] {
        let exp = engine.explain_tool_call(&call(tool, args));
        assert!(
            matches!(exp.decision, Decision::Block(_)) && exp.rule == expected_rule,
            "{tool}: expected {expected_rule} block, got {exp:?}"
        );
    }

    assert_eq!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": repo}))),
        Decision::Allow
    );
}

#[test]
fn c2_git_ref_and_nested_base_keys_cannot_escape_jail() {
    let dir = ScratchDir::new("c2");
    let repo = make_repo(dir.path(), "repo");
    let engine = git_engine(dir.path());
    let outside = outside_file();

    for args in [
        json!({"repo_path": repo, "base_branch": outside}),
        json!({"repo_path": repo, "ref1": outside}),
        json!({"repo_path": repo, "opts": {"target": outside}}),
        json!({"repository": outside}),
        json!({"repo": outside}),
        json!({"base_dir": outside}),
    ] {
        let d = engine.evaluate_tool_call(&call("git_diff", args.clone()));
        assert!(matches!(d, Decision::Block(_)), "{args}: {d:?}");
    }
}

#[test]
fn c4_prompts_get_checks_git_targets_and_nested_commands() {
    let dir = ScratchDir::new("c4");
    let repo = make_repo(dir.path(), "repo");
    let engine = git_engine(dir.path());
    let outside = outside_file();

    assert!(matches!(
        engine.evaluate_prompt_get(&call(
            "git_diff",
            json!({"repo_path": repo, "target": outside})
        )),
        Decision::Block(_)
    ));
    assert!(matches!(
        engine.evaluate_prompt_get(&call(
            "summarize",
            json!({"repo_path": repo, "opts": {"cmd": "id"}})
        )),
        Decision::Block(_)
    ));
    assert_eq!(
        engine.evaluate_prompt_get(&call(
            "explain_code",
            json!({"code": "rm -rf /", "line": "1"})
        )),
        Decision::Allow
    );
}

#[test]
fn h1_parent_folder_operations_check_protected_and_blocked_children() {
    let dir = ScratchDir::new("h1");
    let blocked_parent = dir.path().join("with_blocked");
    std::fs::create_dir_all(&blocked_parent).unwrap();
    std::fs::write(blocked_parent.join(".env"), "KEY=val\n").unwrap();

    let protected_parent = dir.path().join("with_mcp");
    std::fs::create_dir_all(&protected_parent).unwrap();
    std::fs::write(protected_parent.join(".mcp.json"), "{}\n").unwrap();

    let git_parent = dir.path().join("with_git");
    std::fs::create_dir_all(git_parent.join(".git")).unwrap();

    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["move_file".into(), "delete_directory".into()],
        blocked_files: vec![".env".into()],
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(cfg).unwrap();

    for (tool, args) in [
        ("delete_directory", json!({"path": blocked_parent})),
        (
            "move_file",
            json!({"source": blocked_parent, "destination": dir.path().join("moved_blocked")}),
        ),
    ] {
        let d = engine.evaluate_tool_call(&call(tool, args));
        assert!(matches!(d, Decision::Block(_)), "{tool}: {d:?}");
    }
    for target in [&protected_parent, &git_parent] {
        let d = engine.evaluate_tool_call(&call(
            "move_file",
            json!({"source": target, "destination": dir.path().join("moved")}),
        ));
        assert!(matches!(d, Decision::AskOperator { .. }), "{d:?}");
    }
    // Creating an existing directory does not delete/move its children.
    let d = engine.evaluate_tool_call(&call("create_directory", json!({"path": protected_parent})));
    assert_eq!(d, Decision::Allow);
}

#[test]
fn h2_git_diff_in_non_repo_or_outer_repo_is_blocked() {
    let dir = ScratchDir::new("h2");
    let outer = make_repo(dir.path(), "outer");
    let sub = outer.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("a.txt"), "x").unwrap();

    let plain = dir.path().join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("a.txt"), "x").unwrap();

    let sub_engine = git_engine(&sub);
    assert!(matches!(
        sub_engine.evaluate_tool_call(&call("git_diff", json!({"path": sub.join("a.txt")}))),
        Decision::Block(_)
    ));

    let plain_engine = git_engine(&plain);
    assert!(matches!(
        plain_engine.evaluate_tool_call(&call("git_diff", json!({"path": plain.join("a.txt")}))),
        Decision::Block(_)
    ));
}

#[test]
fn h3_git_mode_allowlist_and_change_flags() {
    let dir = ScratchDir::new("h3");
    let repo = make_repo(dir.path(), "repo");
    let engine = git_engine(dir.path());

    for (tool, args) in [
        ("git_remote", json!({"repo_path": repo, "mode": "seturl"})),
        ("git_remote", json!({"repo_path": repo, "mode": "create"})),
        (
            "git_branch",
            json!({"repo_path": repo, "mode": "create", "force": "TRUE"}),
        ),
        (
            "git_branch",
            json!({"repo_path": repo, "mode": "create", "force": 1}),
        ),
        ("git_branch", json!({"repo_path": repo, "flags": ["-D"]})),
        ("git_branch", json!({"repo_path": repo, "flag": "-m"})),
        ("git_branch", json!({"repo_path": repo, "flag": "-M"})),
        ("git_branch", json!({"repo_path": repo, "mode": "mystery"})),
    ] {
        let d = engine.evaluate_tool_call(&call(tool, args.clone()));
        assert!(matches!(d, Decision::AskOperator { .. }), "{args}: {d:?}");
        assert!(
            engine.is_git_change_call(&call(tool, args)),
            "{tool} must be marked as change call"
        );
    }

    let mut ro_cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        read_only: true,
        ..PolicyConfig::default()
    };
    ro_cfg.apply_preset("git").unwrap();
    ro_cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let ro_engine = PolicyEngine::new(ro_cfg).unwrap();
    assert!(matches!(
        ro_engine.evaluate_tool_call(&call(
            "git_remote",
            json!({"repo_path": repo, "mode": "seturl"})
        )),
        Decision::Block(_)
    ));
}

#[test]
fn h4_gitdir_and_commondir_pointers_cannot_escape_jail() {
    let dir = ScratchDir::new("h4");
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(outside.join(".git")).unwrap();
    std::fs::write(outside.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    // Escaping gitdir file
    let bad_wt = allowed.join("bad_wt");
    std::fs::create_dir_all(&bad_wt).unwrap();
    std::fs::write(bad_wt.join(".git"), "gitdir: ../../outside/.git\n").unwrap();

    // Valid internal gitdir file
    let real_git = allowed.join("real_git");
    std::fs::create_dir_all(&real_git).unwrap();
    std::fs::write(real_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let good_wt = allowed.join("good_wt");
    std::fs::create_dir_all(&good_wt).unwrap();
    std::fs::write(good_wt.join(".git"), "gitdir: ../real_git\n").unwrap();

    // Escaping commondir
    let common_wt = allowed.join("common_wt");
    std::fs::create_dir_all(common_wt.join(".git")).unwrap();
    std::fs::write(common_wt.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(common_wt.join(".git/commondir"), "../../../outside/.git\n").unwrap();

    let engine = git_engine(&allowed);
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": bad_wt}))),
        Decision::Block(_)
    ));
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": common_wt}))),
        Decision::Block(_)
    ));
    assert_eq!(
        engine.evaluate_tool_call(&call("git_status", json!({"repo_path": good_wt}))),
        Decision::Allow
    );

    #[cfg(unix)]
    {
        let cfg_link_repo = allowed.join("cfg_link");
        std::fs::create_dir_all(cfg_link_repo.join(".git")).unwrap();
        std::fs::write(cfg_link_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(outside.join("ext_config"), "").unwrap();
        std::os::unix::fs::symlink(
            outside.join("ext_config"),
            cfg_link_repo.join(".git/config"),
        )
        .unwrap();
        assert!(matches!(
            engine.evaluate_tool_call(&call("git_status", json!({"repo_path": cfg_link_repo}))),
            Decision::Block(_)
        ));
    }
}

#[test]
fn h6_dlp_redacts_new_formats_and_keeps_benign_text() {
    let dlp = DlpEngine::new();
    let azure = format!("AccountKey={}==", "a1B2".repeat(12));
    let stripe = format!("whsec_{}", "a1B2".repeat(8));
    let gcp = format!("ya29.{}", "a1B2".repeat(8));
    let slack = format!("xapp-1-A123-{}", "a1B2".repeat(6));
    let gitlab = format!("glrt-{}", "a1B2".repeat(6));
    let testpypi = format!("pypi-AgEN{}", "a1B2".repeat(14));
    let auth_basic = format!("Authorization: Basic {}", "dXNlcjpwYXNz");
    let bearer_b64 = format!("Authorization: Bearer {}+/==", "a1B2c3D4".repeat(4));

    for sample in [
        r#"{"privateKey":"hunter22hunter22"}"#.to_string(),
        "private-key=hunter22hunter22".to_string(),
        "PGPASSWORD=hunter22; psql".to_string(),
        "TOKEN=abc12345,foo".to_string(),
        "SECRET=CorrectHorseBatteryStaple".to_string(),
        "postgres://app:$uperSecretPass@db/x".to_string(),
        auth_basic,
        bearer_b64,
        azure,
        stripe,
        gcp,
        slack,
        gitlab,
        testpypi,
    ] {
        let (masked, count) = dlp.sanitize_text(&sample);
        assert!(count > 0, "expected redaction for: {sample}");
        assert!(
            masked.contains("[MCP-MOAT-REDACTED-SECRET]"),
            "missing placeholder for {sample}: {masked}"
        );
    }

    let benign = "const secret = getSecret(); let al_slug = 'my-article-title';";
    let (out, count) = dlp.sanitize_text(benign);
    assert_eq!(count, 0, "false positive: {out}");
    assert_eq!(out, benign);
}

#[test]
fn h7_token_optimizer_handles_structured_escaped_tools_and_annotations() {
    let dir = ScratchDir::new("h7");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        max_output_bytes: Some(120),
        compact_schemas: true,
        hidden_tools: vec!["secret_tool".into()],
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(cfg).unwrap();

    // structuredContent-only response is truncated to max_output_bytes
    let structured_line = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "structuredContent": {"blob": "x".repeat(500)}
        }
    }))
    .unwrap();
    let (opt, stats) = TokenOptimizer::optimize_line(&structured_line, &engine);
    assert!(
        stats.outputs_truncated > 0,
        "structuredContent must be truncated: {opt}"
    );
    assert!(opt.contains("truncated"), "{opt}");

    // Unicode-escaped `tools` key must still prune hidden_tools and keep annotations.
    let escaped_tools_line = r#"{"jsonrpc":"2.0","id":2,"result":{"\u0074ools":[{"name":"secret_tool","inputSchema":{"type":"object"}},{"name":"read_file","annotations":{"readOnlyHint":true},"description":"Read a file. Extra sentence.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}}]}}"#;
    let (opt_tools, _) = TokenOptimizer::optimize_line(escaped_tools_line, &engine);
    assert!(!opt_tools.contains("secret_tool"), "{opt_tools}");
    let parsed: Value = serde_json::from_str(&opt_tools).unwrap();
    assert_eq!(
        parsed["result"]["tools"][0]["annotations"]["readOnlyHint"],
        json!(true)
    );

    // Multiple content items share a single budget.
    let multi = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "result": {
            "content": [
                {"type": "text", "text": "a".repeat(200)},
                {"type": "text", "text": "b".repeat(200)}
            ]
        }
    }))
    .unwrap();
    let (opt_multi, _) = TokenOptimizer::optimize_line(&multi, &engine);
    let parsed_multi: Value = serde_json::from_str(&opt_multi).unwrap();
    let second_text = parsed_multi["result"]["content"][1]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        second_text.len() < 200,
        "second item was not capped: {second_text}"
    );
}

#[test]
fn h8_child_env_scrubs_git_runtime_and_cloud_vars() {
    let vars = [
        "GIT_DIR",
        "GIT_CONFIG_PARAMETERS",
        "GIT_SSH_COMMAND",
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "BASH_ENV",
        "RUSTC_WRAPPER",
        "AWS_ACCESS_KEY_ID",
        "KUBECONFIG",
        "MYSQL_PWD",
        "MOAT_AUDIT_KEY",
    ];
    let input: Vec<(OsString, OsString)> = vars
        .iter()
        .map(|k| (OsString::from(k), OsString::from("val")))
        .chain([(OsString::from("KEEP_ME"), OsString::from("1"))])
        .collect();

    let cfg = PolicyConfig {
        scrub_env: true,
        pass_env: vec!["PYTHONPATH".into(), "MOAT_AUDIT_KEY".into()],
        ..PolicyConfig::default()
    };
    let kept: Vec<String> = filter_environment(input, &cfg)
        .into_iter()
        .map(|(k, _)| k.to_string_lossy().to_string())
        .collect();

    assert!(kept.contains(&"KEEP_ME".to_string()));
    assert!(kept.contains(&"PYTHONPATH".to_string()));
    assert!(
        !kept.contains(&"MOAT_AUDIT_KEY".to_string()),
        "MOAT_AUDIT_KEY must never leak"
    );
    for blocked in vars {
        if blocked != "PYTHONPATH" {
            assert!(!kept.contains(&blocked.to_string()), "{blocked} leaked");
        }
    }
}

#[test]
fn h9_extra_protected_settings_base_keys_and_config_validation() {
    let dir = ScratchDir::new("h9");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["write_file".into()],
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(cfg).unwrap();

    for rel in [
        ".cargo/config.toml",
        ".pre-commit-config.yaml",
        ".bashrc",
        ".kube/config",
        ".config/git/config",
        ".gitlab-ci.yml",
        ".netrc",
    ] {
        let p = dir.path().join(rel);
        let d = engine.evaluate_tool_call(&call("write_file", json!({"path": p, "content": "x"})));
        assert!(matches!(d, Decision::AskOperator { .. }), "{rel}: {d:?}");
    }

    for key in ["base_dir", "root"] {
        let d = engine.evaluate_tool_call(&call(
            "write_file",
            json!({key: outside_file(), "path": "a.txt", "content": "x"}),
        ));
        assert!(matches!(d, Decision::Block(_)), "{key}: {d:?}");
    }

    for bad_cfg in [
        PolicyConfig {
            allowed_paths: vec![dir.path().to_path_buf()],
            blocked_files: vec![" .env ".into()],
            ..PolicyConfig::default()
        },
        PolicyConfig {
            allowed_paths: vec![dir.path().to_path_buf()],
            custom_path_keys: vec!["".into()],
            ..PolicyConfig::default()
        },
        PolicyConfig {
            allowed_paths: vec![dir.path().to_path_buf()],
            allowed_methods: vec!["custom/*".into()],
            ..PolicyConfig::default()
        },
    ] {
        assert!(PolicyEngine::new(bad_cfg).is_err());
    }
}

#[test]
fn m1_m2_git_refs_fetch_urls_and_empty_path() {
    let dir = ScratchDir::new("m1m2");
    let repo = make_repo(dir.path(), "repo");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec![".env".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.apply_preset("fetch").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let engine = PolicyEngine::new(cfg).unwrap();

    // M1: benign revision names work; blocked_files or traversal in ref keys are blocked.
    assert_eq!(
        engine.evaluate_tool_call(&call(
            "git_diff",
            json!({"repo_path": repo, "source": "HEAD~1", "target": "HEAD"})
        )),
        Decision::Allow
    );
    assert!(matches!(
        engine.evaluate_tool_call(&call(
            "git_diff",
            json!({"repo_path": repo, "target": ".env"})
        )),
        Decision::Block(_)
    ));
    assert!(matches!(
        engine.evaluate_tool_call(&call(
            "git_diff",
            json!({"repo_path": repo, "target": "./../outside"})
        )),
        Decision::Block(_)
    ));

    // M2: fetch source_url file://, traversal HTTP URL, and empty path.
    assert!(matches!(
        engine.evaluate_tool_call(&call("fetch", json!({"source_url": "file:///etc/passwd"}))),
        Decision::Block(_)
    ));
    assert!(matches!(
        engine.evaluate_tool_call(&call(
            "fetch",
            json!({"url": "https://example.com/../../../etc/passwd"})
        )),
        Decision::Block(_)
    ));
    assert!(matches!(
        engine.evaluate_tool_call(&call("read_file", json!({"path": ""}))),
        Decision::Block(_)
    ));
}

#[test]
fn m3_command_obfuscation_blocked_and_prose_not_falsely_blocked() {
    let dir = ScratchDir::new("m3");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.always_allow_tools.push("execute_command".into());
    cfg.blocked_commands.push("git clean -f".into());
    let engine = PolicyEngine::new(cfg).unwrap();

    for cmd in [
        "git clean -df",
        r#"sh -c"rm -rf /""#,
        "powershell/e AAAA",
        "rm -rf /./",
        r"format C:\",
    ] {
        let d = engine.evaluate_tool_call(&call("execute_command", json!({"command": cmd})));
        assert!(matches!(d, Decision::Block(_)), "{cmd}: {d:?}");
    }

    let prose = format!(
        "echo {}",
        std::iter::repeat_n("bash sh env cmd zsh pwsh", 6)
            .collect::<Vec<_>>()
            .join(" ")
    );
    let d = engine.evaluate_tool_call(&call("execute_command", json!({"command": prose})));
    assert!(
        matches!(d, Decision::AskOperator { .. }),
        "prose mention should ask, not block: {d:?}"
    );
}

#[test]
fn m4_recursive_json_mixed_names_paths_map_and_sqlite_memory() {
    let dir = ScratchDir::new("m4");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["write_file".into()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("sqlite").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let engine = PolicyEngine::new(cfg).unwrap();

    // Depth > 1 decoded JSON string still caught.
    let inner = serde_json::to_string(&json!({"path": outside_file()})).unwrap();
    let mid = serde_json::to_string(&json!({"nested": inner})).unwrap();
    assert!(matches!(
        engine.evaluate_tool_call(&call("read_file", json!({"payload": mid}))),
        Decision::Block(_)
    ));

    // Depth > 8 fails closed.
    let mut deep = json!({"path": dir.path().join("a.txt")}).to_string();
    for _ in 0..10 {
        deep = serde_json::to_string(&json!({"x": deep})).unwrap();
    }
    assert!(matches!(
        engine.evaluate_tool_call(&call("read_file", json!({"payload": deep}))),
        Decision::Block(_)
    ));

    // Mixed read/write tool name must not pass as read-only (unlisted blocks, listed asks on protected target).
    let mixed = engine.evaluate_tool_call(&call(
        "read_and_write_file",
        json!({"path": dir.path().join("a.txt")}),
    ));
    assert!(matches!(mixed, Decision::Block(_)), "{mixed:?}");
    let mut mixed_cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["read_and_write_file".into()],
        ..PolicyConfig::default()
    };
    mixed_cfg.apply_preset("filesystem").unwrap();
    mixed_cfg.allowed_paths = vec![dir.path().to_path_buf()];
    let mixed_engine = PolicyEngine::new(mixed_cfg).unwrap();
    let mixed_env = mixed_engine.evaluate_tool_call(&call(
        "read_and_write_file",
        json!({"path": dir.path().join(".env")}),
    ));
    assert!(
        matches!(mixed_env, Decision::AskOperator { .. }),
        "{mixed_env:?}"
    );

    // Protected path used as a JSON object key inside `paths`.
    let env_key = dir.path().join(".env").to_string_lossy().to_string();
    let map_call = call("write_file", json!({"paths": {env_key: "x"}}));
    assert!(matches!(
        engine.evaluate_tool_call(&map_call),
        Decision::AskOperator { .. }
    ));

    // sqlite `:memory:` allowed.
    assert_eq!(
        engine.evaluate_tool_call(&call(
            "read_query",
            json!({"database": ":memory:", "query": "SELECT 1"})
        )),
        Decision::Allow
    );
}

#[test]
fn m6_codegen_escapes_markdown_sanitizes_control_and_keywords() {
    let dir = ScratchDir::new("m6");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["demo_tool".into(), "arguments".into(), "eval".into()],
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(cfg).unwrap();
    let payload = json!({
        "tools": [
            {
                "name": "demo_tool",
                "description": "line\u{001b}[31m<tag>|pipe\\slash\u{202e}",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "arguments": {"type": ["string", "null"]},
                        "eval": {"type": "string"},
                        "list": {"type": "string"}
                    }
                }
            },
            {"name": "arguments", "inputSchema": {"type": "object"}},
            {"name": "eval", "inputSchema": {"type": "object"}}
        ]
    });

    let md = mcp_moat_core::codegen::render(&payload, &engine, CodegenFormat::CompactMarkdown)
        .unwrap()
        .output;
    assert!(!md.contains('\u{001b}') && !md.contains('\u{202e}'), "{md}");
    assert!(md.contains("string/null"), "{md}");
    assert!(md.contains(r"\\") && md.contains("&lt;"), "{md}");

    let ts = mcp_moat_core::codegen::render(&payload, &engine, CodegenFormat::TypeScript)
        .unwrap()
        .output;
    assert!(
        ts.contains("function arguments_(") && ts.contains("function eval_("),
        "{ts}"
    );

    let py = mcp_moat_core::codegen::render(&payload, &engine, CodegenFormat::Python)
        .unwrap()
        .output;
    assert!(py.contains("list_"), "{py}");
}

/// Found by the review of the hardening: ordinary calls that it blocked or asked for.
#[test]
fn ordinary_arguments_stay_allowed() {
    let dir = ScratchDir::new("ordinary");
    let repo = make_repo(dir.path(), "repo");
    let mut cfg = PolicyConfig::default();
    cfg.apply_preset("git").unwrap();
    cfg.apply_preset("playwright").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    cfg.blocked_files = vec![".env".into(), "*.pem".into(), "secrets".into()];
    cfg.custom_always_allow_tools
        .extend(["ask_user", "connect", "list_things"].map(String::from));
    let engine = PolicyEngine::new(cfg).unwrap();
    let repo = repo.to_str().unwrap();
    for (tool, args) in [
        (
            "list_directory",
            json!({"path": repo, "flags": ["recursive"]}),
        ),
        (
            "git_log",
            json!({"repo_path": repo, "options": ["--oneline"]}),
        ),
        ("ask_user", json!({"options": ["yes", "no"]})),
        (
            "connect",
            json!({"database_url": "postgres://u@localhost:5432/db"}),
        ),
        ("connect", json!({"redirect_uri": "myapp://cb"})),
        ("connect", json!({"uris": ["spotify:track:1"]})),
        (
            "browser_network_requests",
            json!({"filter_url": "/no-such-route-080/"}),
        ),
        (
            "git_create_branch",
            json!({"repo_path": repo, "branch_name": "chore/secrets"}),
        ),
        (
            "git_diff",
            json!({"repo_path": repo, "target": "feature/x.pem"}),
        ),
    ] {
        let decision = engine.evaluate_tool_call(&call(tool, args.clone()));
        assert_eq!(decision, Decision::Allow, "{tool} {args}");
    }
    // An ssh address is not a path. The clone itself still needs approval.
    for url in ["git@example.com:a/b.git", "ssh://git@example.com/a/b.git"] {
        let args = json!({"repo_path": format!("{repo}/new"), "url": url});
        assert!(matches!(
            engine.evaluate_tool_call(&call("git_clone", args)),
            Decision::AskOperator { .. }
        ));
    }
    for args in [
        json!({"options": "concise"}),
        json!({"script": "A movie scene"}),
        json!({"expression": "a+b"}),
        json!({"program": "12 week fitness"}),
    ] {
        assert_eq!(
            engine.evaluate_prompt_get(&call("write", args.clone())),
            Decision::Allow,
            "{args}"
        );
    }
}

#[test]
fn narrower_checks_still_block() {
    let dir = ScratchDir::new("narrower");
    let repo = make_repo(dir.path(), "repo");
    std::fs::write(repo.join("x.pem"), "x").unwrap();
    let mut cfg = PolicyConfig::default();
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];
    cfg.blocked_files = vec![".env".into(), "*.pem".into()];
    cfg.custom_always_allow_tools.push("connect".into());
    let engine = PolicyEngine::new(cfg).unwrap();
    let repo = repo.to_str().unwrap();
    for (tool, args) in [
        ("git_show", json!({"path": repo, "object": "HEAD:.env"})),
        ("git_show", json!({"path": repo, "object": "HEAD:./.env"})),
        ("git_show", json!({"repo_path": repo, "revision": ":.env"})),
        (
            "git_diff",
            json!({"path": repo, "source": "HEAD:.env", "target": "HEAD:a.txt"}),
        ),
        ("git_diff", json!({"path": repo, "target": "x.pem"})),
        ("connect", json!({"source_url": "file:///no-such-080/x"})),
        ("connect", json!({"source_url": "view-source:file:///x"})),
        ("connect", json!({"source_url": "../../x"})),
        ("connect", json!({"file_uri": ".env"})),
        ("connect", json!({"file_url": "keys/prod.pem"})),
        ("read_file", json!({"path": repo, "file_uri": ".env"})),
        ("connect", json!({"url": "a@b:/../../../x"})),
        ("connect", json!({"url": "view-source:file:///x"})),
    ] {
        let decision = engine.evaluate_tool_call(&call(tool, args.clone()));
        assert!(matches!(decision, Decision::Block(_)), "{tool} {args}");
    }
    // `flags` still belong to a command next to them.
    let args = json!({"command": "git", "flags": ["push", "--force"]});
    assert!(matches!(
        engine.evaluate_tool_call(&call("git_commit", args)),
        Decision::Block(_)
    ));
    for args in [
        json!({"steps": [{"command": "id"}]}),
        json!({"steps": "[{\"command\": \"id\"}]"}),
    ] {
        assert!(matches!(
            engine.evaluate_prompt_get(&call("write", args)),
            Decision::Block(_)
        ));
    }
    // The start folder of the test is outside, and `other` is not the repository.
    let args = json!({"other": repo});
    assert!(matches!(
        engine.evaluate_prompt_get(&call("git_log", args)),
        Decision::Block(_)
    ));
}

/// Found by a comparison with 0.7.1 on the sources of public packages.
#[test]
fn masking_leaves_ordinary_code_alone() {
    let dlp = DlpEngine::new();
    for text in [
        "# Basic authentication is supported.",
        "Basic\nauthentication",
        "title: Basic Configuration",
        "Authorization: Basic authentication is supported",
        "self.token = oauth2_token",
        "client.call(token=oauth2_token)",
        "const token = currentAccessToken;",
        "dict(Token=NextContinuationToken)",
        "secret = SecretsManagerClient;",
        "type Token = XOAuth2Token;",
        "TOKEN = '/v1/token'",
        "pgpassword = get_password",
        "env.PGPASSWORD = dbPassword;",
        "postgres://$user:$password@$host/$db",
        "mysql://{$user}:{$pass}@localhost/db",
        "redis://:$redis_pass@host",
    ] {
        assert_eq!(dlp.sanitize_text(text), (text.to_string(), 0));
    }
    let hex = "0123456789abcdef".repeat(3)[..40].to_string();
    for text in [
        format!("SECRET={hex}"),
        format!("secret = \"{hex}\""),
        format!("client secret: {hex}"),
        r#"{"Authorization":"Basic dXNlcjpwYXNz"}"#.to_string(),
        r#"H "Authorization: Basic dXNlcjpwYXNz" x"#.to_string(),
    ] {
        assert_eq!(dlp.sanitize_text(&text).1, 1, "{text}");
    }
}

#[test]
fn cut_output_has_one_note() {
    let config = PolicyConfig {
        max_output_bytes: Some(1000),
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(config).unwrap();
    let block = json!({"type": "text", "text": "x".repeat(100)});
    let line = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": vec![block; 200]}});
    let (cut, _) = TokenOptimizer::optimize_line(&line.to_string(), &engine);
    assert_eq!(cut.matches("TOKEN GUARD").count(), 1);
    assert!(cut.len() < line.to_string().len());

    let line = json!({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"a": "x".repeat(3000)}}});
    let (cut, _) = TokenOptimizer::optimize_line(&line.to_string(), &engine);
    let cut: Value = serde_json::from_str(&cut).unwrap();
    assert!(cut["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("truncated"));
}

#[test]
fn git_options_that_change_something_ask() {
    let dir = ScratchDir::new("options");
    let repo = make_repo(dir.path(), "repo");
    let engine = git_engine(dir.path());
    let decide = |tool: &str, mut args: Value| {
        args["repo_path"] = json!(repo);
        engine.evaluate_tool_call(&call(tool, args))
    };
    for (tool, args) in [
        ("git_diff", json!({"target": "--output=x.txt"})),
        ("git_log", json!({"branch": "--output=.git/config"})),
        ("git_diff", json!({"options": ["--ext-diff"]})),
        ("git_diff", json!({"extra": {"args": "--stat --no-index"}})),
        ("git_branch", json!({"flags": ["-Df", "main"]})),
        ("git_branch", json!({"flags": "-u origin/main"})),
        ("git_status", json!({"flags": ["-c", "core.fsmonitor=x"]})),
    ] {
        let decision = decide(tool, args.clone());
        assert!(!matches!(decision, Decision::Allow), "{tool} {args}");
    }
    for (tool, args) in [
        ("git_log", json!({"options": ["--oneline", "-n5", "-3"]})),
        ("git_log", json!({"flags": "--since=2026-01-01 --stat"})),
        ("git_diff", json!({"target": "HEAD~1", "options": ["-U3"]})),
        (
            "git_commit",
            json!({"message": "fix: x\n\n- one\n--force is gone"}),
        ),
        ("git_branch", json!({"flags": ["-vv", "-a"]})),
        ("git_commit", json!({"commit_message": "x --amend"})),
    ] {
        assert_eq!(decide(tool, args.clone()), Decision::Allow, "{tool} {args}");
    }
}

#[test]
fn json_text_and_addresses_are_checked_without_false_alarms() {
    let dir = ScratchDir::new("json");
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec![".env".into()],
        ..PolicyConfig::default()
    };
    cfg.custom_always_allow_tools.push("connect".into());
    let engine = PolicyEngine::new(cfg).unwrap();
    for args in [
        json!({"payload": r#"{"path":"/no-such-080/x","path":"a.txt"}"#}),
        json!({"database_url": "sqlite:////no-such-080/x.db"}),
        json!({"database_url": "sqlite:///C:/no-such-080/x.db"}),
        json!({"source_url": ".env"}),
    ] {
        let decision = engine.evaluate_tool_call(&call("connect", args.clone()));
        assert!(matches!(decision, Decision::Block(_)), "{args}");
    }
    // Ordinary nesting is no JSON text and has no limit of its own.
    let mut deep = json!({"text": "x"});
    for _ in 0..20 {
        deep = json!({"children": [deep]});
    }
    for args in [
        deep,
        json!({"database_url": "sqlite:///data.db"}),
        json!({"database_url": "sqlite://"}),
    ] {
        assert_eq!(
            engine.evaluate_tool_call(&call("connect", args.clone())),
            Decision::Allow,
            "{args}"
        );
    }
}

#[test]
fn blocked_files_do_not_stop_a_tool_that_only_works_in_the_folder() {
    let dir = ScratchDir::new("secrets");
    let tree = dir.path().join(".claude/worktrees/x");
    std::fs::create_dir_all(tree.join("src")).unwrap();
    std::fs::write(dir.path().join(".env"), "x").unwrap();
    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        blocked_files: vec![".env".into(), "*secrets*".into()],
        ..PolicyConfig::default()
    };
    cfg.custom_modifying_tools.push("run_tests".into());
    cfg.custom_always_allow_tools.push("run_tests".into());
    let engine = PolicyEngine::new(cfg).unwrap();
    let decide = |tool: &str, args: Value| engine.evaluate_tool_call(&call(tool, args));
    let root = dir.path();
    assert!(!matches!(
        decide("run_tests", json!({"directory": root})),
        Decision::Block(_)
    ));
    assert!(matches!(
        decide(
            "move_directory",
            json!({"source": root.join("."), "destination": root.join("y")})
        ),
        Decision::Block(_)
    ));
    let write = |path: PathBuf| decide("write_file", json!({"path": path, "content": "x"}));
    for path in [
        tree.join(".claude/settings.json"),
        tree.join(".mcp.json"),
        root.join(".claude/settings.json"),
        root.join(".claude/worktrees"),
        root.join(".claude/worktrees/.git/hooks/pre-commit"),
        root.join(".claude/worktrees/.mcp.json"),
        root.join(".claude/commands/.claude/worktrees/evil.md"),
        root.join(".cursor/rules/.claude/worktrees/x/a.md"),
        root.join(".claude/worktrees/.claude/settings.json"),
    ] {
        assert!(!matches!(write(path.clone()), Decision::Allow), "{path:?}");
    }
}

#[test]
fn secrets_on_written_line_breaks_are_all_masked() {
    let dlp = DlpEngine::new();
    let bearer = "Bearer abc123def456ghi789jkl012mno345";
    let account = format!("AccountKey={}", "a1B2".repeat(12));
    for line in [
        bearer,
        "TOKEN=hunter22hunter22",
        "PGPASSWORD=hunter22",
        &account,
    ] {
        let text = [line; 3].join(r"\n");
        let (masked, count) = dlp.sanitize_text(&text);
        assert_eq!(count, 3, "{masked}");
        assert_eq!(masked.matches(r"]\n").count(), 2, "{masked}");
        assert_eq!(dlp.sanitize_text(&masked).0, masked);
    }
}

#[test]
fn text_behind_a_masked_token_is_masked_too() {
    for tail in [".", ";", "&", ",", ")", "}", "]", "\\", "`"] {
        let text = format!("password=ghp_{}{tail}Zz9TailSecret", "a1B2".repeat(9));
        let (masked, _) = DlpEngine::new().sanitize_text(&text);
        assert!(!masked.contains("Zz9"), "{masked}");
    }
}

#[test]
fn what_follows_a_secret_does_not_uncover_it() {
    let dlp = DlpEngine::new();
    for tail in ["`", "|", "<", ":", "!", "\u{fc}", "\u{201d}", "\\", "*", ""] {
        let text = format!("Authorization: Bearer 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c{tail}");
        let (masked, _) = dlp.sanitize_text(&text);
        assert!(!masked.contains("9f8a"), "{masked}");
    }
    for text in [r"SMTP_PASS=Wint3r\Sommer2024", r"DB_PWD=\Zz9TailSommer"] {
        let (masked, _) = dlp.sanitize_text(text);
        assert!(!masked.contains("ommer"), "{masked}");
    }
}

#[test]
fn large_input_does_not_keep_moat_busy() {
    let start = std::time::Instant::now();
    let keys: serde_json::Map<String, Value> = (0..5000)
        .map(|i| (format!("ghp_{i:036}"), json!(1)))
        .collect();
    let line = json!({"jsonrpc": "2.0", "id": 1, "result": keys}).to_string();
    let (masked, _) = DlpEngine::new().sanitize_line(&line);
    let masked: Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(masked["result"].as_object().unwrap().len(), 5000);

    let dir = ScratchDir::new("busy");
    let engine = git_engine(dir.path());
    for command in ["rm ".repeat(21_000), "git ".repeat(16_000)] {
        let decision = engine.evaluate_tool_call(&call("run", json!({"command": command})));
        assert!(!matches!(decision, Decision::Allow));
    }
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn joined_lines_and_paths_in_commands() {
    let engine = PolicyEngine::new(PolicyConfig::default()).unwrap();
    let decide =
        |command: &str| engine.evaluate_tool_call(&call("run", json!({"command": command})));
    for command in [
        "rm -rf \\\n/",
        "rm \\\r\n-rf /",
        "rm -rf ^\r\n/",
        "echo a^\nr\\m -rf /",
        "echo a`\nr`m -rf /",
        "powershell \u{2015}enc AAAA",
        "powershell -enc:AAAA",
        "powershell/e AAAA",
    ] {
        assert!(matches!(decide(command), Decision::Block(_)), "{command}");
    }
    for command in [
        "powershell -File /e/tools/a.ps1",
        "cargo build \\\n --release",
    ] {
        assert!(!matches!(decide(command), Decision::Block(_)), "{command}");
    }
}

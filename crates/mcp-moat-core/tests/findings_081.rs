//! Regression tests for the external findings 14, 23 and 39 (0.8.1).
use mcp_moat_core::dlp::DlpEngine;
use mcp_moat_core::{Decision, PolicyConfig, PolicyEngine, ToolCallParams};
use serde_json::{json, Value};

const MASK: &str = "[MCP-MOAT-REDACTED-SECRET]";

#[test]
fn masks_current_token_formats_completely() {
    let a = "aB3dE5fG7hJ9kL1mN2pQ";
    let secrets = [
        format!("ghs_{a}{a}"),
        format!("ghs_1234567_eyJ{a}.eyJ{a}_x.{a}-{a}"),
        format!("glpat-{a}.01.0z1abcdef"),
        format!("glcbt-64_{a}"),
        format!("glft-{a}"),
        format!("glagent-{a}{a}"),
        format!("glrtr-{a}"),
        format!("xoxc-123456789012-{a}"),
        format!("xoxd-{a}%2F{a}%2B{a}%3D"),
        format!("AQ.Ab8RN6{a}-{a}_x"),
        format!("whsec_{a}+/{a}w=="),
        format!("https://hooks.slack.com/workflows/T1ABC/A1ABC/123456/{a}"),
        format!("https://hooks.slack.com/triggers/T1ABC/123456/{a}"),
    ];
    let dlp = DlpEngine::new();
    for secret in secrets {
        for (before, after) in [("see ", " next"), ("\"", "\","), ("(", "). Then"), ("", "")] {
            let (out, _) = dlp.sanitize_text(&format!("{before}{secret}{after}"));
            assert_eq!(out, format!("{before}{MASK}{after}"), "{secret}");
        }
        let json = json!({ "text": secret }).to_string().replace('/', "\\/");
        let (out, _) = dlp.sanitize_text(&json);
        assert_eq!(out, format!("{{\"text\":\"{MASK}\"}}"), "{secret}");
    }
    for text in [
        "ghs_token_for_the_installation of the app",
        "FAQ.md and AQ.csv",
        "https://hooks.slack.com/workflows/ is the start of the address",
    ] {
        assert_eq!(dlp.sanitize_text(text).0, text);
    }
}

fn decide(config: PolicyConfig, name: &str, arguments: Value) -> Decision {
    PolicyEngine::new(config)
        .unwrap()
        .evaluate_tool_call(&ToolCallParams {
            name: name.into(),
            arguments: Some(arguments),
        })
}

#[test]
fn non_file_tools_still_checks_evident_paths() {
    let config = |name: &str| PolicyConfig {
        allowed_paths: vec![std::env::temp_dir()],
        always_allow_tools: vec![name.into()],
        non_file_tools: vec![name.into()],
        ..PolicyConfig::default()
    };
    let outside = std::env::current_exe().unwrap();
    for arguments in [
        json!({"attachments": [outside.clone()]}),
        json!({"image": outside}),
        json!({"doc": "../../../etc/passwd"}),
        json!({"doc": "~/.ssh/id_rsa"}),
    ] {
        for tool in ["send_email", "get-sum"] {
            let decision = decide(config(tool), tool, arguments.clone());
            assert!(
                matches!(decision, Decision::Block { .. }),
                "{arguments}: {decision:?}"
            );
        }
    }
    for arguments in [
        json!({}),
        json!({"a": 1, "recipient": "anna@example.test"}),
        json!({"sql": "/* note */ SELECT a/b FROM t"}),
        json!({"text": "and/or, 1/2, see https://example.test/a"}),
    ] {
        let decision = decide(config("send_email"), "send_email", arguments.clone());
        assert!(
            matches!(decision, Decision::Allow),
            "{arguments}: {decision:?}"
        );
    }
}

#[test]
fn masks_tokens_written_with_unicode_escapes_inside_a_text() {
    let dlp = DlpEngine::new();
    let token = r"\u0067\u0068\u0070_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2";
    for text in [
        token.to_string(),
        token.replace('\\', r"\\"),
        token.replace("0070", "0070\\u005F").replace("5F_", "5F"),
    ] {
        assert_eq!(
            dlp.sanitize_text(&format!("a {text} b")).0,
            format!("a {MASK} b")
        );
        assert_eq!(
            dlp.sanitize_line(&format!("a {text} b")).0,
            format!("a {MASK} b")
        );
        let line = json!({"result": {"content": [{"type": "text", "text": text}]}}).to_string();
        assert!(!dlp.sanitize_line(&line).0.contains("a1B2"), "{text}");
    }
    // JSON text inside a text stays valid, and text without a secret stays as it is.
    let inner = format!(r#"{{"note":"\u0022x\u0022","key":"{token}"}}"#);
    let value: Value = serde_json::from_str(&dlp.sanitize_text(&inner).0).unwrap();
    assert_eq!(value, json!({"note": "\"x\"", "key": MASK}));
    let plain = r"password rules: \u0061\u0062 and C:\u0067";
    assert_eq!(dlp.sanitize_text(plain).0, plain);
}

#[test]
fn preset_names_that_differ_only_in_case_are_an_error() {
    let mut config = PolicyConfig {
        allowed_paths: vec![std::env::temp_dir()],
        ..PolicyConfig::default()
    };
    config.presets.insert("Dupe".into(), Default::default());
    assert!(PolicyEngine::new(config.clone()).is_ok());
    config.presets.insert("dupe".into(), Default::default());
    let error = PolicyEngine::new(config).err().unwrap().to_string();
    assert!(error.contains("dupe"), "{error}");
}

#[test]
fn masks_tokens_with_a_hyphen_at_the_end_and_leaves_code_alone() {
    let dlp = DlpEngine::new();
    // Put together here, so that a secret scanner does not take them for real ones.
    let tail = "aB3dE5fG7hJ9kL1mN2p";
    for secret in [
        format!("glpat-{tail}-"),
        "xoxc-123456789012-1234567890-".to_string(),
        format!("glpat-{tail}Q.01.0Z1AbCdEf"),
        "ghs_1234567_e30.eyJzdWIiOiJ4In0.aB3dE5fG7hJ9".to_string(),
        "https://hooks.slack.com/workflows/T1ABC/A1ABC/123/aB3dE5fG7h_end".to_string(),
    ] {
        assert_eq!(
            dlp.sanitize_text(&format!("a {secret} b")).0,
            format!("a {MASK} b")
        );
    }
    for code in [
        "SELECT AQ.customer_billing_address_postal_code FROM t",
        "AQ.createAsyncQueueWithConfiguration(opts)",
        "AQ.DEFAULT_AUTHENTICATION_TIMEOUT_MS",
        "let ghs_123_configuration_flag = true;",
        "Error code ghs_0_unexpected_end_of_stream",
        "open ghs_123_config.prod.json",
        "let x = ghs_123_obj.sub.prop;",
    ] {
        assert_eq!(dlp.sanitize_text(code).0, code);
    }
}

#[test]
fn masks_only_the_secret_in_a_text_with_unicode_escapes() {
    let dlp = DlpEngine::new();
    let tail = "aB3dE5fG7hJ9kL1mN2pQ";
    for (text, expected) in [
        (
            format!(r"a ghs_1234567_eyJhbGciOiJ9\u002eeyJzdWIiOiJ4In0\u002e{tail} b"),
            format!("a {MASK} b"),
        ),
        (
            format!(r"a glpat-{tail}\u002e01\u002e0z1abcdef b"),
            format!("a {MASK} b"),
        ),
        (
            format!(r"a ghp_{tail}{tail}\u0058\u0059 b"),
            format!("a {MASK} b"),
        ),
        (
            format!(r"a https://hooks.slack.com\u002fservices/T1ABC/B1ABC/{tail} b"),
            format!("a {MASK} b"),
        ),
        (
            format!(r"a whsec_{tail}\u002b\u002f1234567890 b"),
            format!("a {MASK} b"),
        ),
        (
            format!(r"a xoxd-{tail}\u00252F12345678 b"),
            format!("a {MASK} b"),
        ),
        (
            r"password\u003dSuperSecretPass123 b".into(),
            format!(r"password\u003d{MASK} b"),
        ),
        (
            r"password\u003d\u0022SuperSecretPass123\u0022 b".into(),
            format!(r"password\u003d{MASK} b"),
        ),
        (
            r"a postgres://admin:SuperSecret123\u0040db.internal/prod".into(),
            format!(r"a postgres://admin:{MASK}\u0040db.internal/prod"),
        ),
        (
            format!(r"Bearer\u0020{tail}{tail} ü"),
            format!(r"Bearer\u0020{MASK} ü"),
        ),
        (
            r#"{"pass\u0077ord": "abcdefgh\u0022SecretTail123"}"#.into(),
            format!(r#"{{"pass\u0077ord": "{MASK}"}}"#),
        ),
        (
            r#"{"pass\u0077ord": "abc\u0020defgh123"}"#.into(),
            format!(r#"{{"pass\u0077ord": "{MASK}"}}"#),
        ),
        // The placeholder stays whole, also if the secret begins like it.
        (
            r"password\u003d\u005b\u004dSecretPass123\u005d b".into(),
            format!(r"password\u003d{MASK} b"),
        ),
        // Two secrets, umlauts and other escapes around them
        (
            format!(r"ü \u0061 ghp_{tail}{tail} \\u0061 \u0067hp_{tail}{tail} C:\\u0062 ü"),
            format!(r"ü \u0061 {MASK} \\u0061 {MASK} C:\\u0062 ü"),
        ),
    ] {
        assert_eq!(dlp.sanitize_text(&text).0, expected, "{text}");
    }
    let key = r"-----BEGIN\u0020RSA\u0020PRIVATE\u0020KEY-----\u000aMIIEowIBAAKCAQEA\u000a-----END\u0020RSA\u0020PRIVATE\u0020KEY-----";
    assert_eq!(
        dlp.sanitize_text(&format!("a {key} b")).0,
        format!("a {MASK} b")
    );
}

#[test]
fn allowed_tools_that_write_by_name_are_modifying() {
    let writes = [
        "filesystem__write_file",
        "mcp_fs_delete_file",
        "fs.writeFile",
        "fileDelete",
        "insert_text",
        "set_content",
        "trash_file",
        "str_replace_based_edit_tool",
        "drop_index",
        "get_or_create",
        "search_replace_in_file",
        "db_execute_sql",
        "sqlite__execute_query",
        "open_webui__delete_user",
        "fetch_mcp__write_file",
        "query_drop_table",
        "log_delete_entries",
        "drop_table",
        "browser_run_code",
        "set_status",
        "check_and_fix",
        "add_issue_comment",
        "merge_pull_request",
        "slack_post_message",
        "kill_process",
    ];
    let reads = [
        "get_workflow_run",
        "list_commits",
        "read_settings",
        "search_issues",
        "get_data_set",
        "browser_snapshot",
        "describe_table",
        "git_status",
        "summarize",
        "workflow_run_get",
        "data_set_info",
        "get_run_and_logs",
        "trash_list",
        "push_rules_get",
        "get_post",
        "open_nodes",
        "read_query",
    ];
    let config = PolicyConfig {
        allowed_paths: vec![std::env::temp_dir()],
        always_allow_tools: writes
            .iter()
            .chain(&reads)
            .map(|name| name.to_string())
            .collect(),
        read_only: true,
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(config).unwrap();
    for name in writes {
        assert!(engine.is_modifying_tool(name), "{name}");
    }
    for name in reads {
        assert!(!engine.is_modifying_tool(name), "{name}");
    }
    // An unknown tool is still blocked and does not ask.
    let config = PolicyConfig {
        allowed_paths: vec![std::env::temp_dir()],
        ..PolicyConfig::default()
    };
    assert!(matches!(
        decide(config, "insert_text", json!({})),
        Decision::Block { .. }
    ));
}

#[test]
fn preset_tools_keep_their_free_arguments() {
    for (preset, tool, arguments) in [
        (
            "fetch",
            "fetch",
            json!({"url": "https://example.test", "headers": {"Referer": "//cdn.example.test/app.js"}}),
        ),
        ("memory", "search_nodes", json!({"query": "/etc/passwd"})),
    ] {
        let mut config = PolicyConfig {
            allowed_paths: vec![std::env::temp_dir()],
            ..PolicyConfig::default()
        };
        config.apply_preset(preset).unwrap();
        assert!(
            matches!(decide(config, tool, arguments), Decision::Allow),
            "{tool}"
        );
    }
}

#[test]
fn a_call_with_very_many_paths_is_blocked_at_once() {
    // Resolves Windows short names such as RUNNER~1, which the path rules reject.
    let folder = std::env::temp_dir().canonicalize().unwrap();
    let text = folder.to_str().unwrap();
    let folder = std::path::PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text));
    let config = PolicyConfig {
        allowed_paths: vec![folder.clone()],
        ..PolicyConfig::default()
    };
    let paths: Vec<_> = (0..200_000)
        .map(|n| folder.join(format!("{n}.txt")))
        .collect();
    let start = std::time::Instant::now();
    let decision = decide(
        config.clone(),
        "read_multiple_files",
        json!({"paths": paths}),
    );
    assert!(
        format!("{decision:?}").contains("200000 paths"),
        "{decision:?}"
    );
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    let same = vec![folder.join("a.txt"); 6_000];
    assert!(matches!(
        decide(config, "read_multiple_files", json!({"paths": same})),
        Decision::Allow
    ));
}

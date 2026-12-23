//! Method allowlist and audit-failure behavior through the proxy, with the mock server behind it.
#![allow(clippy::field_reassign_with_default)] // tests tweak single config fields
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodec};

mod common;

use mcp_moat_core::{AuditLevel, PolicyConfig, PolicyEngine};
use mcp_moat_proxy::ProxyServer;

/// Canonicalizes a path and drops the Windows verbatim `\\?\` prefix, which the policy rejects.
fn plain_canonical(p: &std::path::Path) -> std::path::PathBuf {
    let c = p.canonicalize().unwrap();
    std::path::PathBuf::from(c.to_string_lossy().trim_start_matches(r"\\?\"))
}

/// Sends `lines`, then collects replies until `expected` arrived or 3 seconds passed.
async fn session(
    config: PolicyConfig,
    audit: Option<PathBuf>,
    lines: Vec<Value>,
    expected: usize,
) -> Vec<Value> {
    session_with_args(config, audit, lines, expected, &[]).await
}

async fn session_with_args(
    config: PolicyConfig,
    audit: Option<PathBuf>,
    lines: Vec<Value>,
    expected: usize,
    mock_args: &[&str],
) -> Vec<Value> {
    let mock_bin = common::mock_server_bin();
    let mock_args: Vec<String> = mock_args.iter().map(|a| a.to_string()).collect();
    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let policy = PolicyEngine::new(config).unwrap();
    let mut proxy =
        ProxyServer::with_console(policy, None).with_io(proxy_rx, proxy_tx, proxy_err_tx);
    if let Some(path) = audit {
        proxy = proxy.with_audit(path, AuditLevel::Full);
    }
    let handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &mock_args).await });

    for line in &lines {
        client_tx
            .write_all(format!("{}\n", line).as_bytes())
            .await
            .unwrap();
    }
    client_tx.flush().await.unwrap();

    let mut framed = FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));
    let mut out = Vec::new();
    while out.len() < expected {
        match tokio::time::timeout(Duration::from_secs(3), framed.next()).await {
            Ok(Some(Ok(line))) => out.push(serde_json::from_str::<Value>(&line).unwrap()),
            _ => break,
        }
    }
    drop(client_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    out
}

fn by_id(replies: &[Value], id: i64) -> &Value {
    replies
        .iter()
        .find(|r| r["id"] == json!(id))
        .unwrap_or_else(|| panic!("no reply with id {id}: {replies:?}"))
}

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("moat-{}-{}", name, std::process::id()))
}

#[tokio::test]
async fn unknown_method_is_refused_and_not_forwarded() {
    let replies = session(
        PolicyConfig::default(),
        None,
        vec![
            json!({"jsonrpc": "2.0", "id": 77, "method": "x/delete_all"}),
            // a notification with an unknown method is dropped without any reply
            json!({"jsonrpc": "2.0", "method": "x/delete_all"}),
            json!({"jsonrpc": "2.0", "id": 78, "method": "tools/list"}),
        ],
        2,
    )
    .await;
    assert_eq!(replies.len(), 2, "{replies:?}");
    let refused = by_id(&replies, 77);
    assert_eq!(refused["error"]["code"], json!(-32601));
    assert_eq!(
        refused["error"]["message"],
        json!("Method 'x/delete_all' is not allowed by mcp-moat policy")
    );
    // the server would answer "Method not found: ..." if it had seen the request
    assert!(by_id(&replies, 78)["result"].is_object());
}

#[tokio::test]
async fn unknown_method_name_is_sanitized_in_the_error() {
    let replies = session(
        PolicyConfig::default(),
        None,
        vec![json!({"jsonrpc": "2.0", "id": 1, "method": "x/\n\u{1b}[2Jevil"})],
        1,
    )
    .await;
    let msg = replies[0]["error"]["message"].as_str().unwrap();
    assert!(!msg.contains('\n') && !msg.contains('\u{1b}'), "{msg:?}");
}

#[tokio::test]
async fn unknown_notification_is_audited_as_blocked() {
    let audit = temp("methods-audit.jsonl");
    let _ = std::fs::remove_file(&audit);
    let replies = session(
        PolicyConfig::default(),
        Some(audit.clone()),
        vec![
            json!({"jsonrpc": "2.0", "method": "x/delete_all"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        ],
        1,
    )
    .await;
    assert_eq!(replies.len(), 1, "{replies:?}");
    let log = std::fs::read_to_string(&audit).unwrap();
    let _ = std::fs::remove_file(&audit);
    let line = log
        .lines()
        .find(|l| l.contains("x/delete_all"))
        .expect("the refused notification is audited");
    assert!(line.contains("Block") || line.contains("block"), "{line}");
}

#[tokio::test]
async fn allowed_methods_are_forwarded() {
    let mut config = PolicyConfig::default();
    config.allowed_methods.push("x/delete_all".to_string());
    let replies = session(
        config,
        None,
        vec![json!({"jsonrpc": "2.0", "id": 5, "method": "x/delete_all"})],
        1,
    )
    .await;
    // the answer comes from the mock server, not from the proxy
    let msg = by_id(&replies, 5)["error"]["message"].as_str().unwrap();
    assert_eq!(msg, "Method not found: x/delete_all");
}

#[tokio::test]
async fn standard_methods_and_responses_are_unaffected() {
    let mut lines = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    ];
    let others = [
        "resources/list",
        "resources/templates/list",
        "resources/unsubscribe",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
    ];
    for (i, m) in others.iter().enumerate() {
        lines.push(json!({"jsonrpc": "2.0", "id": 10 + i, "method": m}));
    }
    // a reply to a server request (no method) is passed on; the mock answers it as unknown
    lines.push(json!({"jsonrpc": "2.0", "id": 99, "result": {"roots": []}}));
    let expected = 3 + others.len() + 1;
    let replies = session(PolicyConfig::default(), None, lines, expected).await;
    assert_eq!(replies.len(), expected, "{replies:?}");
    for (i, m) in others.iter().enumerate() {
        let msg = by_id(&replies, 10 + i as i64)["error"]["message"]
            .as_str()
            .unwrap_or("");
        assert!(
            !msg.contains("mcp-moat policy"),
            "{m} must reach the server: {msg}"
        );
    }
    assert!(by_id(&replies, 99)["error"]["message"]
        .as_str()
        .unwrap()
        .starts_with("Method not found"));
}

/// The audit destination is a directory, so every write fails: nothing is forwarded and each
/// request with an id gets an error with its id.
#[tokio::test]
async fn audit_failure_answers_requests_instead_of_dropping_them() {
    let jail = temp("audit-fail-jail");
    std::fs::create_dir_all(&jail).unwrap();
    let jail = plain_canonical(&jail);
    let witness = jail.join("witness.txt");
    let _ = std::fs::remove_file(&witness);
    let bad_audit = temp("audit-fail-dir");
    std::fs::create_dir_all(&bad_audit).unwrap();

    let mut config = PolicyConfig::default();
    config.allowed_paths = vec![jail.clone()];
    config.always_allow_tools.push("echo".to_string());
    let resource_uri = {
        let p = jail.join("a.txt").to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("file://{p}")
        } else {
            format!("file:///{p}")
        }
    };
    let replies = session(
        config,
        Some(bad_audit.clone()),
        vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": witness, "content": "x"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read",
                "params": {"uri": resource_uri}}),
            // notifications get no reply
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ],
        4,
    )
    .await;
    let _ = std::fs::remove_dir_all(&bad_audit);
    let wrote = witness.exists();
    let _ = std::fs::remove_dir_all(&jail);

    assert!(!wrote, "the server must not see the tools/call");
    assert_eq!(replies.len(), 4, "{replies:?}");
    for id in 1..=4 {
        let r = by_id(&replies, id);
        assert_eq!(r["error"]["code"], json!(-32603), "{r}");
        assert_eq!(
            r["error"]["message"],
            json!("Request not forwarded: the audit log could not be written")
        );
    }
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}
    })
}

/// MCP 2026-07-28 is stateless: `server/discover` and `tools/call` arrive without `initialize`.
/// The proxy forwards them with their `_meta` intact and applies policy and DLP as usual.
#[tokio::test]
async fn stateless_2026_07_28_requests_pass_policy_without_initialize() {
    let jail = temp("modern-jail");
    std::fs::create_dir_all(&jail).unwrap();
    let jail = plain_canonical(&jail);
    let witness = jail.join("modern-witness.txt");
    let _ = std::fs::remove_file(&witness);
    let mut config = PolicyConfig::default();
    config.allowed_paths = vec![jail.clone()];
    config.always_allow_tools = vec!["echo".to_string()];
    config.read_only = true;
    let lines = vec![
        json!({"jsonrpc": "2.0", "id": "d1", "method": "server/discover",
               "params": {"_meta": modern_meta()}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "echo", "arguments": {"message": "hi"}, "_meta": modern_meta()}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "write_file",
                          "arguments": {"path": witness.to_string_lossy(), "content": "x"},
                          "_meta": modern_meta()}}),
    ];
    let replies = session_with_args(
        config,
        None,
        lines,
        3,
        &["--mode", "modern", "--leak-secret"],
    )
    .await;
    assert_eq!(replies.len(), 3, "{replies:?}");

    let discover = replies.iter().find(|r| r["id"] == "d1").unwrap();
    assert_eq!(
        discover["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );

    let echo = by_id(&replies, 2)["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    // the mock appends the protocol version it received in `_meta`
    assert!(echo.starts_with("hi "), "{echo}");
    assert!(echo.ends_with("(protocol 2026-07-28)"), "{echo}");
    // DLP still masks the leaked key
    assert!(!echo.contains("sk-1234567890abcdef"), "{echo}");
    assert!(echo.contains("[MCP-MOAT-REDACTED-SECRET]"), "{echo}");

    let blocked = by_id(&replies, 3);
    assert!(
        blocked.get("result").is_none() || blocked["result"]["isError"] == true,
        "{blocked}"
    );
    assert!(
        !witness.exists(),
        "read-only policy must stop the stateless write"
    );
}

/// A server can read files to build a prompt (`git_commit_message` of mcp-server-git), so the
/// path arguments of `prompts/get` are checked too.
#[tokio::test]
async fn prompts_get_checks_path_arguments() {
    let jail = temp("prompt-jail");
    std::fs::create_dir_all(&jail).unwrap();
    let jail = plain_canonical(&jail);
    let outside = jail.parent().unwrap().to_path_buf();
    let config = PolicyConfig {
        allowed_paths: vec![jail.clone()],
        ..PolicyConfig::default()
    };
    let get = |id: u64, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": "prompts/get", "params": params});
    let replies = session(
        config,
        None,
        vec![
            get(1, json!({"name": "p", "arguments": {"repo_path": outside}})),
            get(2, json!({"name": "p", "arguments": {"repo_path": jail}})),
            get(3, json!({"name": "p", "arguments": {"topic": "a/b tests"}})),
            get(4, json!({"name": "p"})),
            get(5, json!({"arguments": {}})),
        ],
        5,
    )
    .await;
    let _ = std::fs::remove_dir_all(&jail);
    assert_eq!(by_id(&replies, 1)["error"]["code"], json!(-32001));
    for id in 2..=4 {
        assert_ne!(by_id(&replies, id)["error"]["code"], json!(-32001), "{id}");
    }
    assert_eq!(by_id(&replies, 5)["error"]["code"], json!(-32602));
}

/// Python servers end a line at `\r` too. A message between two of them must not reach the server
/// as a line of its own.
#[tokio::test]
async fn carriage_returns_do_not_reach_the_server() {
    let policy = PolicyEngine::new(PolicyConfig::default()).unwrap();
    let (mut client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err_rx) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(policy, None).with_io(proxy_rx, proxy_tx, proxy_err_tx);
    let bin = common::mock_server_bin();
    let handle = tokio::spawn(async move { proxy.wrap_and_run(bin, &[]).await });
    let hidden = r#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#;
    let line = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{\"x\":\r{hidden}\r}}}}\r\n"
    );
    client_tx.write_all(line.as_bytes()).await.unwrap();
    let mut framed = FramedRead::new(client_rx, LinesCodec::new());
    let reply = tokio::time::timeout(Duration::from_secs(5), framed.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["id"], json!(1), "one message, read as a whole");
    drop(client_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
}

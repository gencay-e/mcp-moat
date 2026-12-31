//! Proxy regression tests for Round 1 bug-hunt findings (0.8.1 candidates).
use mcp_moat_core::audit::AuditLevel;
use mcp_moat_core::{PolicyConfig, PolicyEngine};
use mcp_moat_proxy::ProxyServer;
use mcp_moat_tty::DirectConsole;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodec};

mod common;

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mcp-moat-proxy-bh081-{label}-{}-{id}",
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

fn file_dump_command(path: &Path) -> (&'static str, Vec<String>) {
    let file = path.display().to_string();
    if cfg!(windows) {
        ("cmd", vec!["/c".to_string(), "type".to_string(), file])
    } else {
        ("cat", vec![file])
    }
}

#[tokio::test]
async fn git_config_allow_always_is_action_scoped() {
    let dir = ScratchDir::new("git-config-scope");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];

    let console = DirectConsole::with_io(&b"a\nn\n"[..], Vec::new());
    let (mut client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), Some(console)).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    let req1 = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "git_config", "arguments": {"repo_path": repo, "key": "user.name", "value": "Alice"}}
    });
    let req2 = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "git_config", "arguments": {"repo_path": repo, "key": "core.fsmonitor", "value": "evil.sh"}}
    });
    client_tx
        .write_all(format!("{req1}\n").as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    client_tx
        .write_all(format!("{req2}\n").as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();
    let r2: Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(10), out.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        r2["result"]["isError"].as_bool(),
        Some(true),
        "AllowAlways on git_config must not auto-allow core.fsmonitor: {r2}"
    );
    drop(client_tx);
    let _ = handle.await;
}

#[tokio::test]
async fn rounded_json_numbers_cannot_collide_in_session_cache() {
    let dir = ScratchDir::new("rounded");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        custom_modifying_tools: vec!["execute_sql".into()],
        non_file_tools: vec!["execute_sql".into()],
        ..PolicyConfig::default()
    };

    let console = DirectConsole::with_io(&b"a\nn\nn\n"[..], Vec::new());
    let (mut client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), Some(console)).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    let req1 = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_sql","arguments":{"id":9007199254740992.0}}}"#;
    let req2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_sql","arguments":{"id":9007199254740993.0}}}"#;
    let req3 = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"execute_sql","arguments":{"id":1.00000000000000001,"note":"1.0"}}}"#;
    for (req, expect_err) in [(req1, false), (req2, true), (req3, true)] {
        client_tx
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        client_tx.flush().await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(10), out.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        if expect_err {
            assert_eq!(resp["result"]["isError"].as_bool(), Some(true), "{resp}");
        }
    }
    drop(client_tx);
    let _ = handle.await;
}

#[tokio::test]
async fn outbound_batch_returns_errors_and_bom_list_changed_clears_cache() {
    let dir = ScratchDir::new("batch-bom");
    let message = dir.path().join("out.jsonl");
    let lines = [
        r#"[{"jsonrpc":"2.0","id":11,"result":{"ok":true}},{"jsonrpc":"2.0","id":12,"result":{"ok":true}}]"#.to_string(),
        r#"[null,{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}]"#.to_string(),
        "\u{feff}{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}".to_string(),
    ];
    std::fs::write(&message, lines.join("\n") + "\n").unwrap();

    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["write_file".into()],
        require_approval_on_write: true,
        ..PolicyConfig::default()
    };
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None);
    let cache = proxy.session_cache();
    cache
        .lock()
        .await
        .allow_always("write_file", Some("write_file"));
    let (client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let proxy = proxy.with_io(proxy_rx, proxy_tx, proxy_err_tx);
    let (cmd, args) = file_dump_command(&message);
    let handle = tokio::spawn(async move { proxy.wrap_and_run(cmd, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    let mut seen = Vec::new();
    while let Ok(Some(Ok(line))) = tokio::time::timeout(Duration::from_secs(5), out.next()).await {
        seen.push(serde_json::from_str::<Value>(&line).unwrap());
        if seen.len() == 3 {
            break;
        }
    }
    drop(client_tx);
    let _ = handle.await;

    assert_eq!(seen.len(), 3, "{seen:?}");
    for (resp, id) in [(&seen[0], 11), (&seen[1], 12)] {
        assert_eq!(resp["id"], json!(id), "{resp}");
        assert_eq!(resp["error"]["code"], json!(-32603), "{resp}");
    }
    assert_eq!(seen[2]["method"], "notifications/tools/list_changed");
    assert!(
        !cache
            .lock()
            .await
            .is_allowed("write_file", Some("write_file")),
        "BOM-prefixed tools/list_changed must clear session cache"
    );
}

#[tokio::test]
async fn oversized_server_request_does_not_inject_client_error() {
    let dir = ScratchDir::new("big-server-req");
    let message = dir.path().join("big.jsonl");
    let big = "x".repeat(16 * 1024 * 1024 + 1024);
    let content = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"sampling/createMessage\",\"params\":{{\"x\":\"{big}\"}}}}\n{{\"jsonrpc\":\"2.0\",\"id\":100,\"result\":{{\"ok\":true}}}}\n"
    );
    std::fs::write(&message, content).unwrap();

    let (client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let (cmd, args) = file_dump_command(&message);
    let handle = tokio::spawn(async move { proxy.wrap_and_run(cmd, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    let line = tokio::time::timeout(Duration::from_secs(15), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        resp["id"],
        json!(100),
        "must not forward id 99 error: {resp}"
    );
    drop(client_tx);
    let _ = handle.await;
}

#[tokio::test]
async fn duplicate_key_client_request_secret_is_not_audited_unredacted() {
    let dir = ScratchDir::new("dup-audit");
    let audit = dir.path().join("audit.jsonl");
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"{secret}","path":"ok.txt"}}}}}}"#
    );

    let (mut client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        audit_log: Some(audit.clone()),
        ..PolicyConfig::default()
    };
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None)
        .with_audit(audit.clone(), AuditLevel::Full)
        .with_io(proxy_rx, proxy_tx, proxy_err_tx);
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    client_tx
        .write_all(format!("{req}\n").as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();
    let line = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["error"]["code"], json!(-32600), "{resp}");
    drop(client_tx);
    let _ = handle.await;

    let logged = std::fs::read_to_string(&audit).unwrap();
    assert!(
        !logged.contains(&secret),
        "secret leaked to audit: {logged}"
    );
}

#[tokio::test]
async fn round2_bom_space_unparseable_batch_secret_id_and_escaped_method() {
    let dir = ScratchDir::new("outbound-r2");
    let message = dir.path().join("out.jsonl");
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    let lines = [
        "\u{feff} {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"bad\x01\"}".to_string(),
        format!(r#"[{{"jsonrpc":"2.0","id":"{secret}","result":{{"ok":true}}}}]"#),
        "{\"jsonrpc\":\"2.0\",\"id\":55,\"\\u006dethod\":\"ping\",\"bad\":}".to_string(),
        r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#.to_string(),
    ];
    std::fs::write(&message, lines.join("\n") + "\n").unwrap();

    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    let (client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let (cmd, args) = file_dump_command(&message);
    let handle = tokio::spawn(async move { proxy.wrap_and_run(cmd, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    let mut seen = Vec::new();
    while let Ok(Some(Ok(line))) = tokio::time::timeout(Duration::from_secs(5), out.next()).await {
        seen.push(line);
        if seen.len() == 3 {
            break;
        }
    }
    drop(client_tx);
    let _ = handle.await;

    assert_eq!(seen.len(), 3, "{seen:?}");
    let r0: Value = serde_json::from_str(&seen[0]).unwrap();
    assert_eq!(r0["id"], json!(1), "{r0}");
    assert_eq!(r0["error"]["code"], json!(-32603), "{r0}");

    assert!(
        !seen[1].contains(&secret),
        "secret leaked in batch id: {}",
        seen[1]
    );
    let r1: Value = serde_json::from_str(&seen[1]).unwrap();
    assert_eq!(r1["error"]["code"], json!(-32603), "{r1}");

    let r2: Value = serde_json::from_str(&seen[2]).unwrap();
    assert_eq!(
        r2["id"],
        json!(2),
        "escaped method id 55 must be suppressed: {r2}"
    );
}

#[tokio::test]
async fn round3_oversized_server_response_redacts_secret_in_id() {
    let dir = ScratchDir::new("big-secret-id");
    let message = dir.path().join("big-secret.jsonl");
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    let big = "x".repeat(16 * 1024 * 1024 + 1024);
    let content = format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{secret}\",\"result\":\"{big}\"}}\n");
    std::fs::write(&message, content).unwrap();

    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    let (client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let (cmd, args) = file_dump_command(&message);
    let handle = tokio::spawn(async move { proxy.wrap_and_run(cmd, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    let line = tokio::time::timeout(Duration::from_secs(15), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(client_tx);
    let _ = handle.await;

    assert!(
        !line.contains(&secret),
        "secret leaked in oversized lost_id: {line}"
    );
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["error"]["code"], json!(-32700), "{resp}");
}

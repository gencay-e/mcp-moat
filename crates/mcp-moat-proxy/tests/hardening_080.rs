//! Proxy regression tests for 0.8.0 security hardening (C3, H3, H5, H10, H11, M5).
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
            "mcp-moat-proxy-h080-{label}-{}-{id}",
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

fn outside_uri() -> &'static str {
    if cfg!(windows) {
        "file:///C:/Windows/System32/drivers/etc/hosts"
    } else {
        "file:///etc/passwd"
    }
}

#[tokio::test]
async fn c3_completion_complete_is_validated_fail_closed() {
    let dir = ScratchDir::new("c3");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(64 * 1024);

    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let requests = [
        // Missing ref.name -> -32602
        (
            1,
            json!({"ref": {"type": "ref/prompt"}, "argument": {"name": "a", "value": "x"}}),
            -32602i64,
        ),
        // ref/resource outside jail -> -32001
        (
            2,
            json!({"ref": {"type": "ref/resource", "uri": outside_uri()}, "argument": {"name": "a", "value": "x"}}),
            -32001i64,
        ),
        // Non-object context.arguments -> -32602
        (
            3,
            json!({"ref": {"type": "ref/prompt", "name": "p"}, "argument": {"name": "a", "value": "x"}, "context": {"arguments": "bad"}}),
            -32602i64,
        ),
        // `argument` must not overwrite `context.arguments.path`
        (
            4,
            json!({
                "ref": {"type": "ref/prompt", "name": "p"},
                "argument": {"name": "path", "value": dir.path().join("ok.txt")},
                "context": {"arguments": {"path": if cfg!(windows) { r"C:\Windows\System32\drivers\etc\hosts" } else { "/etc/passwd" }}}
            }),
            -32001i64,
        ),
    ];

    for (id, params, _) in &requests {
        let req =
            json!({"jsonrpc": "2.0", "id": id, "method": "completion/complete", "params": params});
        client_tx
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
    }
    client_tx.flush().await.unwrap();

    for (id, _, expected_code) in &requests {
        let line = tokio::time::timeout(Duration::from_secs(10), out.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["id"].as_i64(), Some(*id));
        assert_eq!(
            resp["error"]["code"].as_i64(),
            Some(*expected_code),
            "req {id}: {resp}"
        );
    }

    drop(client_tx);
    let _ = handle.await;
}

#[tokio::test]
async fn h5_duplicate_json_keys_in_client_requests_are_rejected() {
    let dir = ScratchDir::new("h5");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        always_allow_tools: vec!["read_file".into()],
        ..PolicyConfig::default()
    };
    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(64 * 1024);

    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let dup_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/passwd","path":"ok.txt"}}}"#;
    client_tx
        .write_all(format!("{dup_req}\n").as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let line = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["error"]["code"].as_i64(), Some(-32600), "{resp}");

    drop(client_tx);
    let _ = handle.await;
}

#[tokio::test]
async fn h3_allow_always_on_git_branch_change_is_action_scoped() {
    let dir = ScratchDir::new("h3cache");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let mut cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    cfg.apply_preset("git").unwrap();
    cfg.allowed_paths = vec![dir.path().to_path_buf()];

    // Answer 'a' (AllowAlways) to the first prompt, then 'n' (Deny) to the second.
    let console = DirectConsole::with_io(&b"a\nn\n"[..], Vec::new());
    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(64 * 1024);

    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), Some(console)).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let req1 = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "git_branch", "arguments": {"repo_path": repo, "mode": "rename", "name": "old"}}
    });
    let req2 = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "git_branch", "arguments": {"repo_path": repo, "mode": "delete", "branchName": "main"}}
    });
    client_tx
        .write_all(format!("{req1}\n").as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();
    let _r1 = tokio::time::timeout(Duration::from_secs(10), out.next())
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
        "AllowAlways on git_branch rename must not authorize delete: {r2}"
    );

    drop(client_tx);
    let _ = handle.await;
}

#[tokio::test]
async fn h11_notifications_cancelled_aborts_pending_approval_and_list_changed_clears_cache() {
    let dir = ScratchDir::new("h11");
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
    assert!(cache
        .lock()
        .await
        .is_allowed("write_file", Some("write_file")));

    // Simulated server that sends notifications/tools/list_changed then replies to ping.
    let (client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(64 * 1024);

    let message = dir.path().join("message.json");
    std::fs::write(
        &message,
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n",
    )
    .unwrap();
    let message = message.display().to_string();
    let (cmd, args) = if cfg!(windows) {
        ("cmd", vec!["/c".to_string(), "type".to_string(), message])
    } else {
        ("cat", vec![message])
    };
    let proxy = proxy.with_io(proxy_rx, proxy_tx, proxy_err_tx);
    let handle = tokio::spawn(async move { proxy.wrap_and_run(cmd, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(64 * 1024));
    let _notif = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap();
    drop(client_tx);
    let _ = handle.await;
    assert!(
        !cache
            .lock()
            .await
            .is_allowed("write_file", Some("write_file")),
        "notifications/tools/list_changed must clear session cache"
    );

    // Ensure notifications/cancelled does not stall or crash proxy when sent with a requestId.
    let cfg2 = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    let (mut client_tx2, proxy_rx2) = tokio::io::duplex(64 * 1024);
    let (proxy_tx2, client_rx2) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx2, _err2) = tokio::io::duplex(64 * 1024);
    let proxy2 = ProxyServer::with_console(PolicyEngine::new(cfg2).unwrap(), None).with_io(
        proxy_rx2,
        proxy_tx2,
        proxy_err_tx2,
    );
    let h2 = tokio::spawn(async move { proxy2.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out2 = FramedRead::new(client_rx2, LinesCodec::new_with_max_length(64 * 1024));
    let cancel =
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 77}});
    client_tx2
        .write_all(format!("{cancel}\n").as_bytes())
        .await
        .unwrap();
    client_tx2
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":78,\"method\":\"ping\"}\n")
        .await
        .unwrap();
    client_tx2.flush().await.unwrap();
    let ping = tokio::time::timeout(Duration::from_secs(10), out2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(ping.contains("\"id\":78"), "{ping}");
    drop(client_tx2);
    let _ = h2.await;
}

#[tokio::test]
async fn m5_monitor_bypass_logged_in_violations_only_and_payload_capped() {
    let dir = ScratchDir::new("m5");
    let audit_path = dir.path().join("audit.jsonl");
    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        monitor_mode: true,
        require_approval_on_write: true,
        audit_log: Some(audit_path.clone()),
        audit_level: AuditLevel::ViolationsOnly,
        ..PolicyConfig::default()
    };
    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(64 * 1024);

    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let big_arg = "x".repeat(8000);
    let req = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "write_file", "arguments": {"path": dir.path().join("a.txt"), "content": big_arg}}
    });
    client_tx
        .write_all(format!("{req}\n").as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(client_tx);
    let _ = handle.await;

    let text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        text.contains("MonitorBypass"),
        "ViolationsOnly audit log must record MonitorBypass: {text}"
    );
    let payload = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find_map(|event| event["payload_preview"].as_str().map(str::to_string))
        .expect("the bypassed call has a payload");
    assert!(
        (1000..=4200).contains(&payload.len()),
        "{} bytes",
        payload.len()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn h10_audit_log_refuses_symlink_target() {
    let dir = ScratchDir::new("h10");
    let target = dir.path().join("real.jsonl");
    let link = dir.path().join("link.jsonl");
    std::fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let cfg = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        audit_log: Some(link),
        ..PolicyConfig::default()
    };
    let (mut client_tx, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(PolicyEngine::new(cfg).unwrap(), None).with_io(
        proxy_rx,
        proxy_tx,
        proxy_err_tx,
    );
    let handle =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(64 * 1024));
    client_tx
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
        .await
        .unwrap();
    client_tx.flush().await.unwrap();
    let line = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(line.contains("-32603"), "{line}");
    drop(client_tx);
    let _ = handle.await;
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "");
}

type Shown = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;

/// An operator who types only when the test says so.
struct Keys(std::sync::mpsc::Receiver<u8>);

impl std::io::Read for Keys {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.recv() {
            Ok(key) => {
                buf[0] = key;
                Ok(1)
            }
            Err(_) => Ok(0),
        }
    }
}

struct Screen(Shown);

impl std::io::Write for Screen {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn operator() -> (DirectConsole, std::sync::mpsc::Sender<u8>, Shown) {
    let (keys, typed) = std::sync::mpsc::channel();
    let shown = Shown::default();
    let console =
        DirectConsole::with_io(std::io::BufReader::new(Keys(typed)), Screen(shown.clone()));
    (console, keys, shown)
}

async fn wait_for_prompts(shown: &Shown, count: usize) {
    for _ in 0..600 {
        let text = String::from_utf8_lossy(&shown.lock().unwrap()).into_owned();
        if text.matches("Allow this operation").count() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("prompt {count} did not appear");
}

fn tool_call(id: u64, name: &str, path: &Path, size: usize) -> String {
    let args = json!({"path": path, "content": "x ".repeat(size / 2)});
    let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}});
    format!("{call}\n")
}

fn asking_policy(dir: &Path) -> PolicyEngine {
    PolicyEngine::new(PolicyConfig {
        allowed_paths: vec![dir.to_path_buf()],
        require_approval_on_write: true,
        ..PolicyConfig::default()
    })
    .unwrap()
}

#[tokio::test]
async fn an_approved_call_is_not_forwarded_without_its_audit_record() {
    let dir = ScratchDir::new("late-audit");
    let log = dir.path().join("audit.jsonl");
    let (console, keys, shown) = operator();
    let (mut client, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(asking_policy(dir.path()), Some(console))
        .with_audit(log.clone(), AuditLevel::Full)
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());

    client
        .write_all(tool_call(1, "write_file", &dir.path().join("f"), 4).as_bytes())
        .await
        .unwrap();
    wait_for_prompts(&shown, 1).await;
    let _ = std::fs::remove_file(&log);
    std::fs::create_dir(&log).unwrap();
    for key in b"y\n" {
        keys.send(*key).unwrap();
    }
    let answer = tokio::time::timeout(Duration::from_secs(20), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["error"]["code"], -32603, "{answer}");
    drop(client);
    let _ = session.await;
}

#[tokio::test(flavor = "multi_thread")]
async fn large_calls_that_wait_for_approval_do_not_stop_the_others() {
    let dir = ScratchDir::new("budget");
    let (console, keys, shown) = operator();
    let (mut client, proxy_rx) = tokio::io::duplex(1024 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(1024 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(asking_policy(dir.path()), Some(console))
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(32 * 1024 * 1024));

    // Four calls take most of the 64 MiB for waiting calls; the fifth needs more than the rest.
    let path = dir.path().join("f");
    for id in 1..=4 {
        client
            .write_all(tool_call(id, "write_file", &path, 15_900_000).as_bytes())
            .await
            .unwrap();
    }
    client
        .write_all(tool_call(5, "read_file", &path, 8_000_000).as_bytes())
        .await
        .unwrap();
    let mut ids = Vec::new();
    let mut next = async || {
        let line = tokio::time::timeout(Duration::from_secs(60), out.next())
            .await
            .expect("no answer: the session hangs")
            .unwrap()
            .unwrap();
        let answer: Value = serde_json::from_str(&line).unwrap();
        ids.push(answer["id"].as_u64().unwrap());
        ids.clone()
    };
    assert_eq!(next().await, [5]);
    for count in 1..=4 {
        wait_for_prompts(&shown, count).await;
        for key in if count == 1 { b"y\n" } else { b"n\n" } {
            keys.send(*key).unwrap();
        }
        next().await;
    }
    ids.sort();
    assert_eq!(ids, [1, 2, 3, 4, 5]);
    drop(client);
    let _ = session.await;
}

#[tokio::test]
async fn a_repeated_id_an_empty_completion_and_line_separators_get_an_answer() {
    let dir = ScratchDir::new("answers");
    let (mut client, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let mut config = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        require_approval_on_write: true,
        ..PolicyConfig::default()
    };
    config.always_allow_tools.push("echo".into());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), None)
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());
    let mut next = async || -> Value {
        let line = tokio::time::timeout(Duration::from_secs(20), out.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!line.contains(['\u{2028}', '\u{85}']), "{line}");
        serde_json::from_str(&line).unwrap()
    };

    for _ in 0..3 {
        client
            .write_all(tool_call(5, "write_file", &dir.path().join("f"), 4).as_bytes())
            .await
            .unwrap();
    }
    for _ in 0..3 {
        assert_eq!(next().await["id"], 5);
    }

    // The mock server does not know the method. An answer of moat would be -32001 or -32602.
    let complete = json!({"jsonrpc": "2.0", "id": 6, "method": "completion/complete", "params": {
        "ref": {"type": "ref/prompt", "name": "p"}, "argument": {"name": "path", "value": ""}, "context": null}});
    client
        .write_all(format!("{complete}\n").as_bytes())
        .await
        .unwrap();
    let answer = next().await;
    assert_eq!(answer["id"], 6);
    let code = answer["error"]["code"].as_i64();
    assert!(![Some(-32001), Some(-32602)].contains(&code), "{answer}");

    let text = "a\u{2028}b\u{85}c";
    let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": text}}});
    client
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    let answer = next().await;
    let all: String = answer.to_string();
    assert!(all.contains(text), "{answer}");
    drop(client);
    let _ = session.await;
}

/// A launcher such as `npx` can end before the server it started.
#[cfg(unix)]
#[tokio::test]
async fn nothing_the_server_started_outlives_the_session() {
    let dir = ScratchDir::new("group");
    let pid_file = dir.path().join("pid");
    let script = format!(
        "sleep 300 >/dev/null 2>&1 & echo $! > '{}'; cat > /dev/null",
        pid_file.display()
    );
    let (client, proxy_rx) = tokio::io::duplex(1024);
    let (proxy_tx, _client_rx) = tokio::io::duplex(1024);
    let (proxy_err, _err) = tokio::io::duplex(1024);
    let proxy = ProxyServer::with_console(asking_policy(dir.path()), None)
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run("sh", &["-c".to_string(), script]).await });
    let mut pid = String::new();
    for _ in 0..100 {
        pid = std::fs::read_to_string(&pid_file).unwrap_or_default();
        if pid.ends_with('\n') {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!pid.trim().is_empty());
    drop(client);
    session.await.unwrap().unwrap();
    for _ in 0..40 {
        let state = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", pid.trim()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&state.stdout).trim().to_string();
        if state.is_empty() || state.starts_with('Z') {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("process {pid} still runs");
}

#[tokio::test]
async fn an_approved_move_does_not_allow_the_way_back() {
    let dir = ScratchDir::new("move");
    std::fs::write(dir.path().join("a"), "a").unwrap();
    std::fs::write(dir.path().join("b"), "b").unwrap();
    let (console, keys, shown) = operator();
    let (mut client, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(asking_policy(dir.path()), Some(console))
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());
    // The same move twice needs one answer, the move back a second one.
    for (id, from, to, typed) in [
        (1, "a", "b", "a\n"),
        (2, "a", "b", ""),
        (3, "b", "a", "n\n"),
    ] {
        let args = json!({"source": dir.path().join(from), "destination": dir.path().join(to)});
        let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "move_file", "arguments": args}});
        client
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        if !typed.is_empty() {
            wait_for_prompts(&shown, if id == 1 { 1 } else { 2 }).await;
            for key in typed.bytes() {
                keys.send(key).unwrap();
            }
        }
        let answer = tokio::time::timeout(Duration::from_secs(20), out.next()).await;
        assert!(answer.unwrap().is_some(), "call {id}");
    }
    drop(client);
    let _ = session.await;
}

#[tokio::test]
async fn an_answer_from_before_a_new_tool_list_is_not_stored() {
    let dir = ScratchDir::new("late-always");
    let (console, keys, shown) = operator();
    let (mut client, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(asking_policy(dir.path()), Some(console));
    let cache = proxy.session_cache();
    let proxy = proxy.with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());
    for id in 1..=2 {
        client
            .write_all(tool_call(id, "write_file", &dir.path().join("f"), 4).as_bytes())
            .await
            .unwrap();
        wait_for_prompts(&shown, id as usize).await;
        if id == 1 {
            // As `notifications/tools/list_changed` does.
            cache.lock().await.clear();
        }
        for key in b"a\n" {
            keys.send(*key).unwrap();
        }
        let answer = tokio::time::timeout(Duration::from_secs(20), out.next()).await;
        assert!(answer.unwrap().is_some());
    }
    drop(client);
    let _ = session.await;
}

#[tokio::test]
async fn a_server_message_that_cannot_be_read_is_withheld() {
    let dir = ScratchDir::new("unreadable");
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let lines = [
        "[INFO] started".to_string(),
        r#"{"jsonrpc":"2.0","id":1,"result":{"n":1e400,"t":"\u0068idden"}}"#.to_string(),
        format!(r#"{{"jsonrpc":"2.0","id":2,"result":{deep}}}"#),
        r#"[{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}]"#.to_string(),
        r#"{"jsonrpc":"2.0","id":3,"method":"sampling/createMessage","params":1e400}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":4,"result":{"n":NaN,"m":[-Infinity],"t":"a \" NaN"}}"#.to_string(),
    ];
    let file = dir.path().join("messages");
    std::fs::write(&file, lines.join("\n") + "\n").unwrap();
    let file = file.display().to_string();
    let (cmd, args) = if cfg!(windows) {
        ("cmd", vec!["/c".to_string(), "type".to_string(), file])
    } else {
        ("cat", vec![file])
    };
    let (_client, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let proxy = ProxyServer::with_console(asking_policy(dir.path()), None)
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session = tokio::spawn(async move { proxy.wrap_and_run(cmd, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());
    let mut seen = Vec::new();
    while let Ok(Some(line)) = tokio::time::timeout(Duration::from_secs(5), out.next()).await {
        seen.push(line.unwrap());
        if seen.len() == 4 {
            break;
        }
    }
    assert_eq!(seen[0], "[INFO] started");
    for (line, id) in [(&seen[1], 1), (&seen[2], 2)] {
        let answer: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            (&answer["id"], &answer["error"]["code"]),
            (&json!(id), &json!(-32603))
        );
    }
    let last: Value = serde_json::from_str(&seen[3]).unwrap();
    assert_eq!(
        last["result"],
        json!({"n": null, "m": [null], "t": "a \" NaN"})
    );
    let _ = session.await;
}

#[tokio::test]
async fn an_approval_does_not_cover_another_large_number() {
    let dir = ScratchDir::new("number");
    let (console, keys, shown) = operator();
    let (mut client, proxy_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let (proxy_err, _err) = tokio::io::duplex(64 * 1024);
    let mut config = PolicyConfig {
        allowed_paths: vec![dir.path().to_path_buf()],
        ..PolicyConfig::default()
    };
    config.custom_always_allow_tools.push("pay".into());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), Some(console))
        .with_io(proxy_rx, proxy_tx, proxy_err);
    let session =
        tokio::spawn(async move { proxy.wrap_and_run(common::mock_server_bin(), &[]).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new());
    for (count, account) in [(1, "18446744073709551616"), (2, "18446744073709551999")] {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":{count},"method":"tools/call","params":{{"name":"pay","arguments":{{"command":"pay","account":{account}}}}}}}"#
        );
        client
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        wait_for_prompts(&shown, count).await;
        for key in b"a\n" {
            keys.send(*key).unwrap();
        }
        let answer = tokio::time::timeout(Duration::from_secs(20), out.next()).await;
        assert!(answer.unwrap().is_some());
    }
    drop(client);
    let _ = session.await;
}

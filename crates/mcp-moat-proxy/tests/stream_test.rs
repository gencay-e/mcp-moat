#![allow(clippy::field_reassign_with_default)] // tests tweak single config fields
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodec};

mod common;

use mcp_moat_core::{PolicyConfig, PolicyEngine};
use mcp_moat_proxy::ProxyServer;

#[tokio::test]
async fn pathless_write_with_command_requires_approval_each_time() {
    let mock_bin = common::mock_server_bin();
    let (mut input, proxy_input) = tokio::io::duplex(4096);
    let (proxy_output, output) = tokio::io::duplex(4096);
    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true;
    config.custom_modifying_tools.push("echo".into());
    let console = mcp_moat_tty::DirectConsole::with_io(std::io::Cursor::new(b"a\nn\n"), Vec::new());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), Some(console));
    let proxy_task = tokio::spawn(async move {
        proxy
            .wrap_and_run_streams(mock_bin, &[], proxy_input, proxy_output, tokio::io::sink())
            .await
    });
    let mut output = FramedRead::new(output, LinesCodec::new());
    for id in [1, 2] {
        let call = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name":"echo", "arguments":{"message":"status", "command":"echo status"}}
        });
        input
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        let line = tokio::time::timeout(Duration::from_secs(5), output.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], id);
        assert_eq!(response["result"]["isError"] == true, id == 2);
    }
    drop(input);
    assert_eq!(proxy_task.await.unwrap().unwrap(), 0);
}

/// A tool without files ignores an added path. "Always" for one call must not cover the next one.
#[tokio::test]
async fn an_added_path_gives_no_lasting_approval_for_a_pathless_write() {
    let mock_bin = common::mock_server_bin();
    let (mut input, proxy_input) = tokio::io::duplex(4096);
    let (proxy_output, output) = tokio::io::duplex(4096);
    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true;
    config.custom_modifying_tools.push("echo".into());
    config.non_file_tools.push("echo".into());
    let console = mcp_moat_tty::DirectConsole::with_io(std::io::Cursor::new(b"a\nn\n"), Vec::new());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), Some(console));
    let proxy_task = tokio::spawn(async move {
        proxy
            .wrap_and_run_streams(mock_bin, &[], proxy_input, proxy_output, tokio::io::sink())
            .await
    });
    let mut output = FramedRead::new(output, LinesCodec::new());
    for id in [1, 2] {
        let call = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name":"echo", "arguments":{"message": format!("query {id}"), "path":"n.txt"}}
        });
        input
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        let line = tokio::time::timeout(Duration::from_secs(5), output.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["result"]["isError"] == true, id == 2, "{response}");
    }
    drop(input);
    assert_eq!(proxy_task.await.unwrap().unwrap(), 0);
}

#[tokio::test]
async fn client_eof_records_cancelled_approval_before_sealing() {
    struct WaitingOperator {
        started: Option<tokio::sync::oneshot::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
        finished: Option<tokio::sync::oneshot::Sender<usize>>,
        reads: usize,
    }

    impl std::io::Read for WaitingOperator {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            if let Some(started) = self.started.take() {
                let _ = started.send(());
                let _ = self.release.recv();
            }
            Ok(0)
        }
    }

    impl Drop for WaitingOperator {
        fn drop(&mut self) {
            let _ = self.finished.take().unwrap().send(self.reads);
        }
    }

    let temp = std::env::var_os("MOAT_TEST_TEMP")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let audit = temp.join(format!(
        "moat-cancelled-approval-{}.jsonl",
        std::process::id()
    ));
    let (mut input, proxy_input) = tokio::io::duplex(4096);
    let (proxy_output, output) = tokio::io::duplex(4096);
    let (started, prompt_started) = tokio::sync::oneshot::channel();
    let (finished, operator_finished) = tokio::sync::oneshot::channel();
    let (release_operator, release) = std::sync::mpsc::channel();
    let console = mcp_moat_tty::DirectConsole::with_io(
        std::io::BufReader::new(WaitingOperator {
            started: Some(started),
            release,
            finished: Some(finished),
            reads: 0,
        }),
        Vec::new(),
    );
    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true;
    config.custom_modifying_tools.push("echo".into());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), Some(console))
        .with_audit(audit.clone(), mcp_moat_core::AuditLevel::Full);
    let mock = common::mock_server_bin();
    let proxy_task = tokio::spawn(async move {
        proxy
            .wrap_and_run_streams(mock, &[], proxy_input, proxy_output, tokio::io::sink())
            .await
    });

    let mut call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "echo", "arguments": {"message": "status"}}
    });
    input
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), prompt_started)
        .await
        .expect("operator prompt must start")
        .unwrap();

    call["id"] = json!(2);
    let ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping"});
    input
        .write_all(format!("{call}\n{ping}\n").as_bytes())
        .await
        .unwrap();
    let mut output = FramedRead::new(output, LinesCodec::new());
    let pong = tokio::time::timeout(Duration::from_secs(5), output.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&pong).unwrap()["id"], 3);
    drop(input);

    let code = tokio::time::timeout(Duration::from_secs(5), proxy_task)
        .await
        .expect("shutdown must not wait for operator input")
        .unwrap()
        .unwrap();
    drop(release_operator);
    assert_eq!(code, 0);
    let reads = tokio::time::timeout(Duration::from_secs(5), operator_finished)
        .await
        .unwrap()
        .unwrap();

    let content = std::fs::read_to_string(&audit).unwrap();
    std::fs::remove_file(audit).unwrap();
    assert_eq!(
        reads, 1,
        "the queued request must not prompt after shutdown"
    );
    let report =
        mcp_moat_core::verify_audit_log_with_options(content.as_bytes(), None, true).unwrap();
    assert!(report.is_valid, "{report:?}");
    let events: Vec<Value> = content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["method"], "session_end");
    let calls: Vec<_> = events
        .iter()
        .filter(|event| event["method"] == "tools/call")
        .collect();
    assert_eq!(
        calls.len(),
        2,
        "pending approval must be recorded before sealing"
    );
    for call in calls {
        assert_eq!(call["tool_name"], "echo");
        assert_eq!(call["operator_decision"], "Cancelled");
    }
}

#[tokio::test]
async fn repeated_proxy_runs_create_independently_sealed_audit_sessions() {
    let temp = std::env::var_os("MOAT_TEST_TEMP")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let audit = temp.join(format!("moat-repeat-audit-{}.jsonl", std::process::id()));
    let proxy =
        ProxyServer::with_console(PolicyEngine::new(PolicyConfig::default()).unwrap(), None)
            .with_audit(audit.clone(), mcp_moat_core::AuditLevel::Full);
    for _ in 0..2 {
        let code = proxy
            .wrap_and_run_streams(
                common::mock_server_bin(),
                &[],
                tokio::io::empty(),
                tokio::io::sink(),
                tokio::io::sink(),
            )
            .await
            .unwrap();
        assert_eq!(code, 0);
    }
    let content = std::fs::read(&audit).unwrap();
    std::fs::remove_file(audit).unwrap();
    let report =
        mcp_moat_core::verify_audit_log_with_options(content.as_slice(), None, true).unwrap();
    assert_eq!(report.total_records, 2);
    assert!(report.is_valid, "{report:?}");
}

#[tokio::test]
async fn client_eof_times_out_when_child_does_not_read_stdin() {
    let input = format!(
        "{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"fixture":"x".repeat(256 * 1024)}})
    );
    let proxy =
        ProxyServer::with_console(PolicyEngine::new(PolicyConfig::default()).unwrap(), None);
    let code = tokio::time::timeout(
        Duration::from_secs(6),
        proxy.wrap_and_run_streams(
            common::mock_server_bin(),
            &["--hold-stdin-open".into()],
            std::io::Cursor::new(input.into_bytes()),
            tokio::io::sink(),
            tokio::io::sink(),
        ),
    )
    .await
    .expect("shutdown must finish within the grace period")
    .unwrap();
    assert_eq!(code, 1);
}

#[tokio::test]
async fn test_stream_1000_requests_and_stderr_overflow_stress() {
    let mock_bin = common::mock_server_bin();
    // 200,000 bytes > 128 KiB to trigger OS kernel pipe buffer overflow test
    let args = vec!["--dump-stderr".to_string(), "200000".to_string()];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(1024 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(1024 * 1024);
    let (proxy_err_tx, client_err_rx) = tokio::io::duplex(1024 * 1024);

    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).expect("PolicyEngine failed");
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    // Autonomous client drain of stderr to verify > 128 KiB emitted and drained
    let stderr_drain_handle = tokio::spawn(async move {
        let mut reader = client_err_rx;
        let mut total_bytes = 0;
        let mut buf = [0u8; 8192];
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total_bytes += n;
        }
        total_bytes
    });

    let total_expected = 1001; // 1 initialize + 1000 synthetic requests
    let response_reader_handle = tokio::spawn(async move {
        let mut framed_out =
            FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));
        let mut received = 0;
        let mut received_ids = HashSet::new();

        while let Some(line_res) = framed_out.next().await {
            let line = line_res.expect("Error reading response line from proxy");
            let val: Value = serde_json::from_str(&line).expect("Invalid JSON in response");
            assert_eq!(
                val.get("jsonrpc").and_then(|v| v.as_str()),
                Some("2.0"),
                "Invalid jsonrpc version"
            );
            if let Some(id) = val.get("id").and_then(|i| i.as_i64()) {
                received_ids.insert(id);
            }
            received += 1;
            if received == total_expected {
                break;
            }
        }
        (received, received_ids)
    });

    // 1. Send initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "stress-test", "version": "1.0" }
        }
    });
    client_tx
        .write_all(format!("{}\n", init_req).as_bytes())
        .await
        .unwrap();

    // 2. Send initialized notification
    let init_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    client_tx
        .write_all(format!("{}\n", init_notif).as_bytes())
        .await
        .unwrap();

    // 3. Send 1,000 synthetic requests
    for i in 1..=1000 {
        let req = match i % 3 {
            0 => json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "ping"
            }),
            1 => json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "tools/call",
                "params": {
                    "name": "echo",
                    "arguments": {
                        "message": format!("msg-{}", i)
                    }
                }
            }),
            _ => json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "tools/list"
            }),
        };
        client_tx
            .write_all(format!("{}\n", req).as_bytes())
            .await
            .unwrap();
    }
    client_tx.flush().await.unwrap();

    // Wait for all 1001 responses
    let (received_count, received_ids) =
        tokio::time::timeout(Duration::from_secs(15), response_reader_handle)
            .await
            .expect("Timeout waiting for 1,000+ responses")
            .expect("Response reader task failed");

    assert_eq!(
        received_count, total_expected,
        "Zero dropped frames: expected {} responses",
        total_expected
    );
    assert_eq!(
        received_ids.len(),
        total_expected,
        "Every request must have a unique matched response ID"
    );

    // Close client input to terminate child server cleanly
    drop(client_tx);

    let exit_code = tokio::time::timeout(Duration::from_secs(5), proxy_handle)
        .await
        .expect("Timeout waiting for proxy shutdown")
        .expect("Proxy task panicked")
        .expect("Proxy failed with error");

    assert_eq!(exit_code, 0, "Mock server should exit with 0");

    let drained_stderr_bytes = tokio::time::timeout(Duration::from_secs(5), stderr_drain_handle)
        .await
        .expect("Timeout draining stderr")
        .expect("Stderr drain panicked");

    assert!(
        drained_stderr_bytes >= 131072,
        "Expected >128 KiB stderr drained without deadlock, got {} bytes",
        drained_stderr_bytes
    );
}

#[tokio::test]
async fn test_ping_bypass_overtakes_waiting_calls() {
    let mock_bin = common::mock_server_bin();
    // Simulate server processing delay of 1500ms on tool calls. The ping must arrive well
    // before that; the margin keeps the test stable on slow CI runners.
    let args = vec!["--delay".to_string(), "1500".to_string()];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).unwrap();
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // 1. Send slow tool call (id: 10)
    let slow_call = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": { "message": "slow" }
        }
    });
    client_tx
        .write_all(format!("{}\n", slow_call).as_bytes())
        .await
        .unwrap();

    // Small yield to ensure slow call is received by proxy first
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 2. Send keepalive ping (id: 99)
    let ping = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "ping"
    });
    client_tx
        .write_all(format!("{}\n", ping).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    // 3. Read first response - MUST be the ping (id: 99) due to Ping-Bypass!
    let first_line = tokio::time::timeout(Duration::from_millis(1000), framed_out.next())
        .await
        .expect("Ping response should arrive fast via bypass before slow tool call completes")
        .expect("Expected stream line")
        .unwrap();

    let first_val: Value = serde_json::from_str(&first_line).unwrap();
    assert_eq!(
        first_val.get("id").and_then(|i| i.as_i64()),
        Some(99),
        "Ping must overtake slow tool call"
    );

    // 4. Read second response - the slow tool call (id: 10)
    let second_line = tokio::time::timeout(Duration::from_secs(5), framed_out.next())
        .await
        .expect("Timeout waiting for tool call response")
        .expect("Expected stream line")
        .unwrap();

    let second_val: Value = serde_json::from_str(&second_line).unwrap();
    assert_eq!(second_val.get("id").and_then(|i| i.as_i64()), Some(10));

    drop(client_tx);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn test_fail_closed_error_responses() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).unwrap();
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // 1. Send JSON-RPC Batch array -> Fail-Closed (-32600)
    client_tx
        .write_all(b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]\n")
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let batch_resp_line = framed_out.next().await.unwrap().unwrap();
    let batch_resp: Value = serde_json::from_str(&batch_resp_line).unwrap();
    assert_eq!(
        batch_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32600),
        "Batch request must fail-closed with -32600"
    );

    // 2. Send malformed JSON line -> Fail-Closed (-32700)
    client_tx
        .write_all(b"{\"invalid\": json line without closing\n")
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let parse_err_line = framed_out.next().await.unwrap().unwrap();
    let parse_resp: Value = serde_json::from_str(&parse_err_line).unwrap();
    assert_eq!(
        parse_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32700),
        "Malformed JSON line must fail-closed with -32700"
    );

    // 3. Send tools/call without name/valid params -> Fail-Closed (-32602)
    let invalid_tool_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {}
    });
    client_tx
        .write_all(format!("{}\n", invalid_tool_call).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let invalid_tool_resp_line = framed_out.next().await.unwrap().unwrap();
    let invalid_tool_resp: Value = serde_json::from_str(&invalid_tool_resp_line).unwrap();
    assert_eq!(
        invalid_tool_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32602),
        "tools/call without valid params/name must fail-closed with -32602"
    );

    // 4. Confirm proxy continues to process normal requests after errors
    let normal_req = json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" });
    client_tx
        .write_all(format!("{}\n", normal_req).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let normal_resp_line = framed_out.next().await.unwrap().unwrap();
    let normal_resp: Value = serde_json::from_str(&normal_resp_line).unwrap();
    assert_eq!(normal_resp.get("id").and_then(|i| i.as_i64()), Some(5));

    drop(client_tx);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn test_max_frame_size_limit_16mb() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(32 * 1024 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(1024 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(1024 * 1024);

    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).unwrap();
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // Send an oversized frame (> 16 MB)
    let payload = "A".repeat(16 * 1024 * 1024 + 1024);
    let oversized_msg = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"echo\",\"params\":{{\"name\":\"echo\",\"arguments\":{{\"message\":\"{}\"}}}}}}\n", payload);
    client_tx.write_all(oversized_msg.as_bytes()).await.unwrap();
    client_tx.flush().await.unwrap();

    // Expect fail-closed Parse error (-32700)
    let resp_line = framed_out.next().await.unwrap().unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(
        resp.get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32700),
        "Oversized frame >16MB must fail-closed with -32700"
    );

    drop(client_tx);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn test_ast_dlp_secret_redaction_in_stream() {
    let mock_bin = common::mock_server_bin();
    let args = vec!["--leak-secret".to_string()];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).unwrap();
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // Send echo call that mock server will append secret to
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": { "message": "hello" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_line = framed_out.next().await.unwrap().unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();

    let content_text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        content_text.contains("[MCP-MOAT-REDACTED-SECRET]"),
        "Secret must be redacted by AST-DLP"
    );
    assert!(
        !content_text.contains("sk-1234567890abcdef1234567890abcdef"),
        "Raw secret must never leak to client"
    );

    drop(client_tx);
    let _ = proxy_handle.await;

    // Check stderr redaction as well
    let mut err_reader = client_err_rx;
    let mut err_str = String::new();
    let _ = err_reader.read_to_string(&mut err_str).await;
    if !err_str.is_empty() {
        assert!(
            err_str.contains("[MCP-MOAT-REDACTED-SECRET]"),
            "Stderr secret must also be sanitized by DLP"
        );
    }
}

#[tokio::test]
async fn test_operator_approval_and_session_cache() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let temp_root = {
        let p = std::env::temp_dir();
        #[cfg(windows)]
        {
            let c = p.canonicalize().unwrap_or(p);
            let s = c.to_string_lossy();
            std::path::PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
        }
        #[cfg(not(windows))]
        {
            p
        }
    };

    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true; // Force AskOperator on write_file
    config.allowed_paths = vec![temp_root.clone()];
    let policy = PolicyEngine::new(config).unwrap();

    // Virtual direct console: operator enters 'a' (AllowAlways) on first prompt
    let console_input = std::io::Cursor::new(b"a\n");
    let console_output = Vec::new();
    let console = mcp_moat_tty::DirectConsole::with_io(console_input, console_output);

    let proxy =
        ProxyServer::with_console(policy, Some(console)).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let test_file = temp_root.join(format!("test_approval_{}.txt", std::process::id()));
    let test_file_str = test_file.to_str().unwrap().replace('\\', "/");

    // 1. First write_file call: triggers operator prompt -> operator types 'a' (AllowAlways)
    let req1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": test_file_str,
                "content": "hello world"
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", req1).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp1_line = tokio::time::timeout(Duration::from_secs(3), framed_out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resp1: Value = serde_json::from_str(&resp1_line).unwrap();
    assert_eq!(resp1.get("id").and_then(|i| i.as_i64()), Some(1));
    assert!(
        resp1.get("result").is_some() && resp1["result"]["isError"] != true,
        "First write_file should succeed after operator 'a': {resp1}"
    );

    // 2. Second write_file call: should be auto-approved by session_cache WITHOUT prompting console!
    let req2 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": test_file_str,
                "content": "second write without prompt"
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", req2).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp2_line = tokio::time::timeout(Duration::from_secs(3), framed_out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resp2: Value = serde_json::from_str(&resp2_line).unwrap();
    assert_eq!(resp2.get("id").and_then(|i| i.as_i64()), Some(2));
    assert!(
        resp2.get("result").is_some() && resp2["result"]["isError"] != true,
        "Second write_file must be auto-approved via SessionApprovalCache: {resp2}"
    );

    // The console has no further answers. A different path or tool must be denied.
    for (id, tool, path) in [
        (3, "write_file", format!("{test_file_str}.other")),
        (4, "delete_file", test_file_str.clone()),
    ] {
        let request = json!({"jsonrpc":"2.0", "id":id, "method":"tools/call",
            "params":{"name":tool,"arguments":{"path":path,"content":"changed"}}});
        client_tx
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        client_tx.flush().await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(3), framed_out.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], id);
        assert_eq!(
            response["result"]["isError"], true,
            "approval must stay scoped"
        );
    }

    drop(client_tx);
    let _ = proxy_handle.await;
    let _ = std::fs::remove_file(&test_file);
}

#[tokio::test]
async fn write_approval_expires_when_proxy_starts_another_session() {
    let mock_bin = common::mock_server_bin();
    let root = std::env::current_dir().unwrap();
    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true;
    config.custom_modifying_tools.push("echo".into());
    config.allowed_paths = vec![root.clone()];
    let console = mcp_moat_tty::DirectConsole::with_io(std::io::Cursor::new(b"a\nn\n"), Vec::new());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), Some(console));
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "echo", "arguments": {
            "message": "hello", "path": root.join("session-approval.txt")
        }}
    });

    for expected_denial in [false, true] {
        let (mut input, proxy_input) = tokio::io::duplex(4096);
        let (proxy_output, output) = tokio::io::duplex(4096);
        let session =
            proxy.wrap_and_run_streams(mock_bin, &[], proxy_input, proxy_output, tokio::io::sink());
        let request = format!("{request}\n");
        let client = async move {
            let mut output = FramedRead::new(output, LinesCodec::new());
            input.write_all(request.as_bytes()).await.unwrap();
            output.next().await.unwrap().unwrap()
        };
        let (code, line) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(session, client)
        })
        .await
        .unwrap();
        assert_eq!(code.unwrap(), 0);
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], 1);
        assert_eq!(
            response["result"]["isError"] == true,
            expected_denial,
            "{response}"
        );
    }
}

#[tokio::test]
async fn test_no_prompt_denial_reason_is_truthful() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true;
    let policy = PolicyEngine::new(config).unwrap();

    // `--no-prompt`: no console at all
    let proxy = ProxyServer::with_console(policy, None).with_io(proxy_rx, proxy_tx, proxy_err_tx);
    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": ".env", "content": "X=1" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_line = tokio::time::timeout(Duration::from_secs(10), framed_out.next())
        .await
        .expect("no-prompt denial must not hang")
        .unwrap()
        .unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();

    assert_eq!(resp["result"]["isError"].as_bool(), Some(true));
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("[MCP-MOAT: IMMUTABLE_POLICY_VIOLATION]\nAction blocked: "));
    assert!(
        text.contains(
            "Approval required (protected file, command, unlisted tool or require_approval_on_write), but --no-prompt is set, so the call was denied"
        ),
        "unexpected reason: {text}"
    );
    assert!(
        !text.contains("rejected by operator in prompt"),
        "must not claim an operator rejected it: {text}"
    );
    assert!(text.contains("INSTRUCTION FOR AGENT:"));

    drop(client_tx);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn test_operator_rejection() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.require_approval_on_write = true;
    let policy = PolicyEngine::new(config).unwrap();

    // Virtual direct console: operator types 'n' (deny)
    let console_input = std::io::Cursor::new(b"n\n");
    let console_output = Vec::new();
    let console = mcp_moat_tty::DirectConsole::with_io(console_input, console_output);

    let proxy =
        ProxyServer::with_console(policy, Some(console)).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "test.txt",
                "content": "malicious edit"
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", req).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_line = framed_out.next().await.unwrap().unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();

    assert_eq!(resp.get("id").and_then(|i| i.as_i64()), Some(1));
    assert_eq!(resp["result"]["isError"].as_bool(), Some(true));
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("rejected by operator"),
        "Should contain operator rejection message"
    );

    drop(client_tx);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn test_stream_audit_logging_and_tamper_evidence() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let tmp_dir = std::env::temp_dir();
    let audit_file = tmp_dir.join(format!("stream_audit_test_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_file);

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).unwrap();

    let proxy = ProxyServer::new(policy)
        .with_audit(audit_file.clone(), mcp_moat_core::AuditLevel::Full)
        .with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // 1. Initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "audit-test", "version": "1.0" }
        }
    });
    client_tx
        .write_all(format!("{}\n", init_req).as_bytes())
        .await
        .unwrap();

    let _init_resp = framed_out.next().await.unwrap().unwrap();

    // 2. Ping
    let ping_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" });
    client_tx
        .write_all(format!("{}\n", ping_req).as_bytes())
        .await
        .unwrap();
    let _ping_resp = framed_out.next().await.unwrap().unwrap();

    // 3. Call echo with secret to verify DLP sanitization in audit preview
    let secret_payload = ["ghp", "123456789012345678901234567890123456"].join("_");
    let echo_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": {
                "message": format!("Token: {}", secret_payload)
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", echo_req).as_bytes())
        .await
        .unwrap();
    let _echo_resp = framed_out.next().await.unwrap().unwrap();

    // 4. Close client input to terminate
    drop(client_tx);
    let exit_code = proxy_handle.await.unwrap().unwrap();
    assert_eq!(exit_code, 0);

    // 5. Verify audit log file was written and is cryptographically intact
    assert!(
        audit_file.exists(),
        "Audit log file must be created on disk"
    );
    let content = std::fs::read_to_string(&audit_file).unwrap();
    assert!(!content.trim().is_empty(), "Audit log should have entries");

    // DLP assertion: raw secret token must NOT be present in audit log!
    assert!(
        !content.contains(&secret_payload),
        "Forensic audit log must redact raw secrets via AST-DLP!"
    );

    let reader = std::io::BufReader::new(std::fs::File::open(&audit_file).unwrap());
    let report = mcp_moat_core::verify_audit_log(reader).unwrap();
    assert!(report.is_valid, "Audit log hash chain must verify as valid");
    assert!(
        report.total_records >= 3,
        "Expected at least 3 audit records"
    );

    // 6. Tamper with audit log and verify detection
    let mut tampered_lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
    // Tamper with middle event
    tampered_lines[1] = tampered_lines[1].replace("ping", "tampered_call");
    let tampered_log = tampered_lines.join("\n");

    let tampered_report = mcp_moat_core::verify_audit_log(tampered_log.as_bytes()).unwrap();
    assert!(
        !tampered_report.is_valid,
        "Tampered log must be detected as invalid"
    );
    assert_eq!(
        tampered_report.tampered_sequence,
        Some(2),
        "Tamper must point to line 2"
    );

    let _ = std::fs::remove_file(&audit_file);
}

#[tokio::test]
async fn test_stream_monitor_mode_simulated_block_and_bypass() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let tmp_dir = std::env::temp_dir();
    let audit_file = tmp_dir.join(format!("stream_monitor_test_{}.jsonl", std::process::id()));
    let monitor_target = tmp_dir.join(format!("stream_monitor_target_{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&audit_file);

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.monitor_mode = true;
    config.read_only = true; // Would normally cause Decision::Block for write_file
    let policy = PolicyEngine::new(config).unwrap();

    let proxy = ProxyServer::new(policy)
        .with_audit(audit_file.clone(), mcp_moat_core::AuditLevel::Full)
        .with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // 1. Send modifying tool call in read-only mode -> Decision::Block
    // In monitor mode, it MUST be forwarded, NOT blocked with tool_error_result!
    let write_req = json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": monitor_target.to_str().unwrap(),
                "content": "monitor mode test"
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", write_req).as_bytes())
        .await
        .unwrap();

    let resp_line = framed_out.next().await.unwrap().unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();

    assert_eq!(resp.get("id").and_then(|i| i.as_i64()), Some(100));
    assert_ne!(
        resp.get("result")
            .and_then(|r| r.get("isError"))
            .and_then(|e| e.as_bool()),
        Some(true),
        "Response in monitor mode must not be an error frame"
    );

    // Close client input and wait for proxy to shut down
    drop(client_tx);
    let exit_code = proxy_handle.await.unwrap().unwrap();
    assert_eq!(exit_code, 0);

    // Check that audit log recorded the event as MonitorForwarded
    assert!(audit_file.exists());
    let audit_content = std::fs::read_to_string(&audit_file).unwrap();
    assert!(
        audit_content.contains("MonitorForwarded"),
        "Audit log must contain operator_decision MonitorForwarded: {}",
        audit_content
    );
    assert!(
        audit_content.contains("write_file"),
        "Audit log must record the write_file tool call: {}",
        audit_content
    );

    let _ = std::fs::remove_file(&monitor_target);
    let _ = std::fs::remove_file(&audit_file);
}

#[tokio::test]
async fn test_protocol_edge_cases_id_preservation_and_notifications() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.read_only = true; // Enforce read-only so write_file is blocked
    let policy = PolicyEngine::new(config).unwrap();
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // 1. Float ID (42.5) on blocked tool call
    let req_float = json!({
        "jsonrpc": "2.0",
        "id": 42.5,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req_float).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_float_line = framed_out.next().await.unwrap().unwrap();
    let resp_float: Value = serde_json::from_str(&resp_float_line).unwrap();
    assert_eq!(
        resp_float["id"],
        json!(42.5),
        "Float ID must be exactly preserved in response"
    );
    assert_eq!(resp_float["result"]["isError"], json!(true));

    // 2. Negative Integer ID (-42) on blocked tool call
    let req_neg = json!({
        "jsonrpc": "2.0",
        "id": -42,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req_neg).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_neg_line = framed_out.next().await.unwrap().unwrap();
    let resp_neg: Value = serde_json::from_str(&resp_neg_line).unwrap();
    assert_eq!(
        resp_neg["id"],
        json!(-42),
        "Negative ID must be exactly preserved in response"
    );

    // 3. String ID ("my-string-id-123") on blocked tool call
    let req_str = json!({
        "jsonrpc": "2.0",
        "id": "my-string-id-123",
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req_str).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_str_line = framed_out.next().await.unwrap().unwrap();
    let resp_str: Value = serde_json::from_str(&resp_str_line).unwrap();
    assert_eq!(
        resp_str["id"],
        json!("my-string-id-123"),
        "String ID must be exactly preserved"
    );

    // 4. Large u64 ID (18446744073709551615) on blocked tool call
    let req_u64 = json!({
        "jsonrpc": "2.0",
        "id": 18446744073709551615u64,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req_u64).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_u64_line = framed_out.next().await.unwrap().unwrap();
    let resp_u64: Value = serde_json::from_str(&resp_u64_line).unwrap();
    assert_eq!(
        resp_u64["id"],
        json!(18446744073709551615u64),
        "u64::MAX ID must be exactly preserved"
    );

    // 5. Zero ID (0) on blocked tool call
    let req_zero = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req_zero).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_zero_line = framed_out.next().await.unwrap().unwrap();
    let resp_zero: Value = serde_json::from_str(&resp_zero_line).unwrap();
    assert_eq!(
        resp_zero["id"],
        json!(0),
        "Zero ID must be exactly preserved"
    );

    // 6. Explicit Null ID ("id": null) on blocked tool call
    let req_null = json!({
        "jsonrpc": "2.0",
        "id": null,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", req_null).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_null_line = framed_out.next().await.unwrap().unwrap();
    let resp_null: Value = serde_json::from_str(&resp_null_line).unwrap();
    assert_eq!(
        resp_null["id"],
        Value::Null,
        "Explicit null ID must be preserved as null"
    );

    // 7. Notification (NO "id" field) on blocked tool call:
    // JSON-RPC 2.0 Spec: "The Server MUST NOT reply to a Notification".
    let notif_tool = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": "file.txt", "content": "blocked" }
        }
    });
    client_tx
        .write_all(format!("{}\n", notif_tool).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    // Send a normal ping with id: 9999 right after the notification
    let follow_up_ping = json!({
        "jsonrpc": "2.0",
        "id": 9999,
        "method": "ping"
    });
    client_tx
        .write_all(format!("{}\n", follow_up_ping).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    // Next line read MUST be the ping response (id: 9999) - NOT a null response for the notification!
    let next_resp_line = framed_out.next().await.unwrap().unwrap();
    let next_resp: Value = serde_json::from_str(&next_resp_line).unwrap();
    assert_eq!(
        next_resp["id"],
        json!(9999),
        "Notification MUST NOT produce a response; next response must be the follow-up ping"
    );

    // 8. Invalid JSON-RPC Request (valid JSON, but missing "jsonrpc" field) -> -32600 Invalid Request
    let req_no_jsonrpc = json!({
        "id": 88,
        "method": "ping"
    });
    client_tx
        .write_all(format!("{}\n", req_no_jsonrpc).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_invalid_line = framed_out.next().await.unwrap().unwrap();
    let resp_invalid: Value = serde_json::from_str(&resp_invalid_line).unwrap();
    assert_eq!(
        resp_invalid["error"]["code"],
        json!(-32600),
        "Missing jsonrpc field must return -32600 Invalid Request"
    );

    // 9. Non-2.0 jsonrpc version ("1.0") -> -32600 Invalid Request
    let req_bad_ver = json!({
        "jsonrpc": "1.0",
        "id": 89,
        "method": "ping"
    });
    client_tx
        .write_all(format!("{}\n", req_bad_ver).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let resp_bad_ver_line = framed_out.next().await.unwrap().unwrap();
    let resp_bad_ver: Value = serde_json::from_str(&resp_bad_ver_line).unwrap();
    assert_eq!(
        resp_bad_ver["error"]["code"],
        json!(-32600),
        "Wrong jsonrpc version must return -32600 Invalid Request"
    );

    drop(client_tx);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn test_stream_token_optimization_compact_schemas_hidden_tools_and_output_budget() {
    let mock_bin = common::mock_server_bin();
    let args: Vec<String> = vec![];

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, _client_err_rx) = tokio::io::duplex(256 * 1024);

    let mut config = PolicyConfig::default();
    config.compact_schemas = true;
    config.max_output_bytes = Some(30);
    config.hidden_tools = vec!["write_file".to_string()];
    config.always_allow_tools.push("echo".to_string());
    let policy = PolicyEngine::new(config).unwrap();
    let proxy = ProxyServer::new(policy).with_io(proxy_rx, proxy_tx, proxy_err_tx);

    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });

    let mut framed_out =
        FramedRead::new(client_rx, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    // 1. Request tools/list -> write_file must be hidden/pruned, only echo remains
    let tools_list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });
    client_tx
        .write_all(format!("{}\n", tools_list_req).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let list_resp_line = framed_out.next().await.unwrap().unwrap();
    let list_resp: Value = serde_json::from_str(&list_resp_line).unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1, "write_file must be pruned from tools/list");
    assert_eq!(tools[0]["name"].as_str(), Some("echo"));

    // 2. Calling hidden tool write_file directly -> blocked by policy
    let hidden_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "secret.txt",
                "content": "should fail"
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", hidden_call).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let hidden_resp_line = framed_out.next().await.unwrap().unwrap();
    let hidden_resp: Value = serde_json::from_str(&hidden_resp_line).unwrap();
    assert_eq!(hidden_resp["result"]["isError"].as_bool(), Some(true));
    assert!(
        hidden_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hidden and disabled by policy"),
        "Calling a hidden tool must be blocked"
    );

    // 3. Call echo with output exceeding max_output_bytes (30 bytes) -> truncated with Token Guard banner
    let long_echo = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": {
                "message": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_excess_payload"
            }
        }
    });
    client_tx
        .write_all(format!("{}\n", long_echo).as_bytes())
        .await
        .unwrap();
    client_tx.flush().await.unwrap();

    let echo_resp_line = framed_out.next().await.unwrap().unwrap();
    let echo_resp: Value = serde_json::from_str(&echo_resp_line).unwrap();
    let text = echo_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("[MCP-MOAT TOKEN GUARD: truncated"),
        "Output exceeding max_output_bytes must be truncated with Token Guard notice, got: {}",
        text
    );

    drop(client_tx);
    let _ = proxy_handle.await;
}

/// Client and prompt often share a terminal: output of the server must not cover or imitate an
/// open prompt. It arrives after the answer.
#[tokio::test]
async fn server_stderr_waits_while_a_prompt_is_open() {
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
    struct Screen(tokio::sync::mpsc::UnboundedSender<String>);
    impl std::io::Write for Screen {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(String::from_utf8_lossy(data).into_owned());
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (keys, key_rx) = std::sync::mpsc::channel();
    let (screen_tx, mut screen) = tokio::sync::mpsc::unbounded_channel();
    let console = mcp_moat_tty::DirectConsole::with_io(
        std::io::BufReader::with_capacity(1, Keys(key_rx)),
        Screen(screen_tx),
    );

    let (mut client_tx, proxy_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_tx, client_rx) = tokio::io::duplex(256 * 1024);
    let (proxy_err_tx, mut client_err_rx) = tokio::io::duplex(256 * 1024);
    let mut config = PolicyConfig::default();
    config.always_allow_tools.push("echo".to_string());
    config
        .custom_modifying_tools
        .push("deploy_site".to_string());
    let proxy = ProxyServer::with_console(PolicyEngine::new(config).unwrap(), Some(console))
        .with_io(proxy_rx, proxy_tx, proxy_err_tx);
    let mock_bin = common::mock_server_bin();
    let args = vec!["--stderr-on-call".to_string(), "500".to_string()];
    let proxy_handle = tokio::spawn(async move { proxy.wrap_and_run(mock_bin, &args).await });
    let mut out = FramedRead::new(client_rx, LinesCodec::new_with_max_length(1024 * 1024));

    let call = |id: u32, tool: &str| {
        let params = json!({"name": tool, "arguments": {"message": "x"}});
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}).to_string()
            + "\n"
    };
    client_tx
        .write_all(call(1, "deploy_site").as_bytes())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while !screen.recv().await.unwrap().contains("Allow this") {}
    })
    .await
    .expect("prompt opens");

    client_tx
        .write_all(call(2, "echo").as_bytes())
        .await
        .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(10), out.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(answer.contains("\"id\":2"), "{answer}");
    let mut buf = [0u8; 4096];
    assert!(
        tokio::time::timeout(Duration::from_millis(700), client_err_rx.read(&mut buf))
            .await
            .is_err(),
        "server output reached the terminal during the prompt"
    );

    for key in b"n\n" {
        keys.send(*key).unwrap();
    }
    let read = tokio::time::timeout(Duration::from_secs(10), client_err_rx.read(&mut buf))
        .await
        .expect("held output arrives after the answer")
        .unwrap();
    assert!(read > 100);
    drop(client_tx);
    let _ = tokio::time::timeout(Duration::from_secs(10), proxy_handle).await;
}

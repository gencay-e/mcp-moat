use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[cfg(windows)]
#[tokio::test]
async fn windows_wrap_resolves_cmd_from_path() {
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("moat-cmd-regression-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("moat-test-launch.cmd"),
        "@echo off\r\necho batch-launch-ok\r\n",
    )
    .unwrap();
    let path = std::env::join_paths(
        std::iter::once(dir.clone())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let output = Command::new(get_moat_bin())
        .args(["wrap", "--preset", "filesystem", "--", "moat-test-launch"])
        .env("PATH", path)
        .env("PATHEXT", ".EXE;.CMD;.BAT")
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "Windows PATH batch launch failed");
    assert!(String::from_utf8_lossy(&output.stdout).contains("batch-launch-ok"));
}

#[cfg(windows)]
#[tokio::test]
async fn windows_codegen_resolves_cmd_and_preserves_arguments() {
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("moat-codegen-regression-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("moat-codegen-launch.cmd");
    std::fs::write(
        &script,
        format!(
            "@echo off\r\n\"{}\" %*\r\n",
            get_mock_server_bin().display()
        ),
    )
    .unwrap();
    let path = std::env::join_paths(
        std::iter::once(dir.clone())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let output = Command::new(get_moat_bin())
        .args(["codegen", "--format", "ts", "--", "moat-codegen-launch"])
        .env("PATH", path)
        .env("PATHEXT", ".CMD;.EXE;.BAT")
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "Windows codegen PATH batch launch failed"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("echo"));

    let marker = dir.join("injected.txt");
    let _ = std::fs::remove_file(&marker);
    std::fs::write(&script, "@echo off\r\necho %1\r\n").unwrap();
    let argument = format!("hello & echo injected > {}", marker.display());
    let output = Command::new(get_moat_bin())
        .args(["wrap", "--", script.to_str().unwrap(), &argument])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "Windows batch argument launch failed"
    );
    assert!(!marker.exists(), "batch argument executed a shell command");
    assert!(String::from_utf8_lossy(&output.stdout).contains("hello & echo injected"));
}

fn get_moat_bin() -> &'static str {
    env!("CARGO_BIN_EXE_moat")
}

#[tokio::test]
async fn codegen_handles_verbose_server_startup() {
    let output = Command::new(get_moat_bin())
        .args(["codegen", "--format", "ts", "--"])
        .arg(get_mock_server_bin())
        .arg("--verbose-startup")
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("echo"));
}

#[tokio::test]
async fn codegen_stops_when_server_rejects_initialization() {
    let output = Command::new(get_moat_bin())
        .args(["codegen", "--format", "ts", "--"])
        .arg(get_mock_server_bin())
        .arg("--reject-initialize")
        .output()
        .await
        .unwrap();
    assert!(
        !output.status.success(),
        "codegen ignored initialization rejection"
    );
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("rejected initialization"));
}

#[cfg(unix)]
#[tokio::test]
async fn codegen_reaps_server_after_stdout_closes() {
    let pid_file = std::env::temp_dir().join(format!("moat-codegen-pid-{}", std::process::id()));
    let result = Command::new(get_moat_bin())
        .args([
            "codegen",
            "--",
            "sh",
            "-c",
            r#"printf '%s\n' "$$" > "$1"; exec 1>&-; exec sleep 30"#,
            "codegen-fixture",
        ])
        .arg(&pid_file)
        .output()
        .await
        .unwrap();
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::fs::remove_file(pid_file).unwrap();
    let still_running = Command::new("sh")
        .args([
            "-c",
            r#"kill -0 "$1" 2>/dev/null && kill -KILL "$1""#,
            "check-fixture",
        ])
        .arg(pid.to_string())
        .status()
        .await
        .unwrap()
        .success();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("before returning initialize"));
    assert!(
        !still_running,
        "codegen left its server running after an error"
    );
}

#[tokio::test]
async fn child_environment_is_scrubbed_for_wrap_and_codegen() {
    let directory = std::env::temp_dir().join(format!("moat-env-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    for (label, config, expected) in [
        ("default", "", false),
        (
            "pass",
            "pass_env = [\"GITHUB_TOKEN\", \"MOAT_AUDIT_KEY\"]\n",
            true,
        ),
        (
            "clear",
            "clear_env = true\npass_env = [\"GITHUB_TOKEN\", \"MOAT_AUDIT_KEY\"]\n",
            true,
        ),
    ] {
        let policy = directory.join(format!("{label}.toml"));
        std::fs::write(&policy, config).unwrap();
        for action in ["wrap", "codegen"] {
            let mut command = Command::new(get_moat_bin());
            command
                .stdin(Stdio::null())
                .args([action, "--config"])
                .arg(&policy)
                .arg("--")
                .arg(get_mock_server_bin())
                .args([
                    "--expect-env-absent",
                    "MOAT_AUDIT_KEY",
                    "--expect-env-absent",
                    "CLIENT_SECRET_VALUE",
                    "--expect-env-absent",
                    "OPENAI_API_KEY",
                    "--expect-env-absent",
                    "DB_PASSWORD",
                    if expected {
                        "--expect-env-present"
                    } else {
                        "--expect-env-absent"
                    },
                    "GITHUB_TOKEN",
                    if label == "clear" {
                        "--expect-env-absent"
                    } else {
                        "--expect-env-present"
                    },
                    "PUBLIC_VALUE",
                ])
                .env("MOAT_AUDIT_KEY", "test-key")
                .env("CLIENT_SECRET_VALUE", "private")
                .env("OPENAI_API_KEY", "private")
                .env("DB_PASSWORD", "private")
                .env("GITHUB_TOKEN", "private")
                .env("PUBLIC_VALUE", "public");
            let result = command.output().await.unwrap();
            assert!(
                result.status.success(),
                "Child environment case failed: {label}/{action}"
            );
            if action == "codegen" {
                assert!(
                    String::from_utf8_lossy(&result.stdout).contains("echo"),
                    "Codegen child did not answer"
                );
            }
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

fn get_mock_server_bin() -> PathBuf {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let moat = Path::new(get_moat_bin());
        let is_release = moat
            .ancestors()
            .any(|dir| dir.file_name().and_then(|n| n.to_str()) == Some("release"));
        let mut cmd = std::process::Command::new(env!("CARGO"));
        cmd.args([
            "build",
            "--locked",
            "--manifest-path",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../mcp-moat-proxy/Cargo.toml"),
            "--example",
            "mock_server",
            "--message-format=json-render-diagnostics",
        ]);
        if is_release {
            cmd.arg("--release");
        }
        let output = cmd.output().expect("build mock_server example");
        assert!(
            output.status.success(),
            "failed to build mock_server example: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) {
                if msg.get("reason").and_then(|v| v.as_str()) == Some("compiler-artifact")
                    && msg.pointer("/target/name").and_then(|v| v.as_str()) == Some("mock_server")
                {
                    if let Some(executable) = msg.get("executable").and_then(|v| v.as_str()) {
                        return PathBuf::from(executable);
                    }
                }
            }
        }
        panic!("mock_server example executable not reported by cargo build");
    })
    .clone()
}

#[tokio::test]
async fn test_cli_help() {
    let moat = get_moat_bin();

    let output = Command::new(moat)
        .arg("--help")
        .output()
        .await
        .expect("Failed to execute moat --help");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("sits between an MCP client and an MCP server"));
    assert!(stdout.contains("wrap"));
    assert!(stdout.contains("init"));
}

#[tokio::test]
async fn test_cli_init_command() {
    let moat = get_moat_bin();
    let tmp_dir = std::env::temp_dir();
    let config_path = tmp_dir.join(format!("moat_init_test_{}.toml", std::process::id()));
    let _ = std::fs::remove_file(&config_path);

    // 1. Initial creation
    let output = Command::new(moat)
        .args(["init", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat init");

    assert!(output.status.success(), "moat init must succeed");
    assert!(config_path.exists(), "Config file must be created on disk");

    let content = std::fs::read_to_string(&config_path).unwrap();
    assert!(content.contains("allowed_paths"));
    assert!(content.contains("blocked_commands"));

    // 2. Re-creation without --force should fail
    let fail_output = Command::new(moat)
        .args(["init", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat init again");

    assert!(
        !fail_output.status.success(),
        "moat init without --force must fail on existing file"
    );

    // 3. Re-creation with --force should succeed
    let force_output = Command::new(moat)
        .args(["init", config_path.to_str().unwrap(), "--force"])
        .output()
        .await
        .expect("Failed to execute moat init with --force");

    assert!(
        force_output.status.success(),
        "moat init with --force must overwrite successfully"
    );

    let _ = std::fs::remove_file(&config_path);
}

#[tokio::test]
async fn test_cli_wrap_mock_server_e2e() {
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();
    assert!(
        mock_server.exists(),
        "mock_server binary must be built at {:?}",
        mock_server
    );

    let mut child = Command::new(moat)
        .args(["wrap", "--", mock_server.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap");

    let mut stdin = child.stdin.take().expect("Child stdin unavailable");
    let stdout = child.stdout.take().expect("Child stdout unavailable");
    let mut reader = BufReader::new(stdout).lines();

    // 1. Send initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "e2e-test", "version": "1.0" }
        }
    });
    stdin
        .write_all(format!("{}\n", init_req).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let init_resp_line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
        .await
        .expect("Timeout waiting for initialize response")
        .expect("Error reading stdout")
        .expect("Unexpected EOF");

    let init_resp: Value = serde_json::from_str(&init_resp_line).unwrap();
    assert_eq!(init_resp["id"].as_i64(), Some(1));
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"].as_str(),
        Some("mock-mcp-server")
    );

    // 2. Send ping
    let ping_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" });
    stdin
        .write_all(format!("{}\n", ping_req).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let ping_resp_line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
        .await
        .expect("Timeout waiting for ping response")
        .expect("Error reading stdout")
        .expect("Unexpected EOF");

    let ping_resp: Value = serde_json::from_str(&ping_resp_line).unwrap();
    assert_eq!(ping_resp["id"].as_i64(), Some(2));

    // 3. Close stdin and wait for clean exit
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("Timeout waiting for moat to exit")
        .expect("Child wait failed");

    assert_eq!(status.code(), Some(0));
}

#[tokio::test]
async fn test_cli_wrap_read_only_mode() {
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();

    let mut child = Command::new(moat)
        .args(["wrap", "--read-only", "--", mock_server.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap --read-only");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();

    // Send write_file call which must be blocked by --read-only policy
    let write_call = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "foo.txt",
                "content": "bar"
            }
        }
    });
    stdin
        .write_all(format!("{}\n", write_call).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let resp_line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp["id"].as_i64(), Some(10));
    assert_eq!(resp["result"]["isError"].as_bool(), Some(true));
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("Read-only policy active"),
        "Expected read-only violation message"
    );

    drop(stdin);
    let _ = child.wait().await;
}

#[tokio::test]
async fn test_cli_wrap_no_prompt_auto_denies() {
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();

    let mut child = Command::new(moat)
        .args([
            "wrap",
            "--no-prompt",
            "--require-approval",
            "--",
            mock_server.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap --no-prompt");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();

    let write_call = json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "foo.txt",
                "content": "bar"
            }
        }
    });
    stdin
        .write_all(format!("{}\n", write_call).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    // Must receive auto-denial immediately instead of hanging waiting for operator
    let resp_line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
        .await
        .expect("Should not hang waiting for prompt")
        .unwrap()
        .unwrap();

    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp["id"].as_i64(), Some(20));
    assert_eq!(resp["result"]["isError"].as_bool(), Some(true));
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("but --no-prompt is set, so the call was denied"),
        "unexpected reason: {text}"
    );
    assert!(!text.contains("rejected by operator in prompt"));

    drop(stdin);
    let _ = child.wait().await;
}

#[tokio::test]
async fn test_cli_wrap_audit_log_and_verify() {
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();

    let tmp_dir = std::env::temp_dir();
    let audit_log = tmp_dir.join(format!("cli_audit_test_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_log);

    let mut child = Command::new(moat)
        .args([
            "wrap",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--audit-level",
            "full",
            "--read-only",
            "--",
            mock_server.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap with audit");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();

    // 1. Initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "audit-cli-test", "version": "1.0" }
        }
    });
    stdin
        .write_all(format!("{}\n", init_req).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let _ = reader.next_line().await.unwrap().unwrap();

    // 2. Ping
    let ping_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" });
    stdin
        .write_all(format!("{}\n", ping_req).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let _ = reader.next_line().await.unwrap().unwrap();

    // 3. Blocked write_file
    let write_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "test.txt",
                "content": "blocked"
            }
        }
    });
    stdin
        .write_all(format!("{}\n", write_call).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let _ = reader.next_line().await.unwrap().unwrap();

    drop(stdin);
    let _ = child.wait().await;

    assert!(audit_log.exists(), "Audit log must exist on disk");

    // 4. Verify audit log with `moat audit verify`
    let verify_output = Command::new(moat)
        .args(["audit", "verify", audit_log.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat audit verify");

    let stderr = String::from_utf8_lossy(&verify_output.stderr);
    assert!(
        verify_output.status.success(),
        "moat audit verify must succeed. Stderr: {}",
        stderr
    );
    assert!(
        stderr.contains("PASSED"),
        "Expected PASSED status in output"
    );
    assert!(
        stderr.contains("INTACT (SHA-256)"),
        "Expected INTACT report"
    );

    // 5. Query audit log with `moat audit query`
    let query_output = Command::new(moat)
        .args([
            "audit",
            "query",
            audit_log.to_str().unwrap(),
            "--violations-only",
        ])
        .output()
        .await
        .expect("Failed to execute moat audit query");

    assert!(query_output.status.success());
    let stdout = String::from_utf8_lossy(&query_output.stdout);
    assert!(
        stdout.contains("write_file"),
        "Violations query should show blocked write_file tool call"
    );
    assert!(
        stdout.contains("BLOCK"),
        "Query output should show BLOCK decision"
    );

    // 6. Tamper detection test with `moat audit verify`
    let original_content = std::fs::read_to_string(&audit_log).unwrap();
    let tampered_content = original_content.replacen("ping", "tampered_call", 1);
    std::fs::write(&audit_log, tampered_content).unwrap();

    let tampered_output = Command::new(moat)
        .args(["audit", "verify", audit_log.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat audit verify on tampered log");

    assert!(
        !tampered_output.status.success(),
        "moat audit verify must fail on tampered audit log"
    );
    let tampered_stderr = String::from_utf8_lossy(&tampered_output.stderr);
    assert!(
        tampered_stderr.contains("FAILED (TAMPER DETECTED)"),
        "Expected tamper detected in stderr"
    );

    let _ = std::fs::remove_file(&audit_log);
}

#[tokio::test]
async fn test_cli_audit_query_violations_includes_operator_deny_and_dlp() {
    use mcp_moat_core::audit::{AuditChain, AuditDecision, AuditDirection};

    let moat = get_moat_bin();
    let tmp_dir = std::env::temp_dir();
    let audit_log = tmp_dir.join(format!(
        "cli_query_violations_test_{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_log);

    let mut chain = AuditChain::new("sess-query-test");

    // 1. Normal Allow (should be filtered out by --violations-only)
    let e1 = chain.create_event(
        "2026-10-24T00:00:01Z".to_string(),
        AuditDirection::Inbound,
        "initialize".to_string(),
        None,
        None,
        Some(AuditDecision::Allow),
        None,
        None,
        None,
    );

    // 2. Operator Deny (MUST be included in --violations-only)
    let e2 = chain.create_event(
        "2026-10-24T00:00:02Z".to_string(),
        AuditDirection::Inbound,
        "tools/call".to_string(),
        Some("delete_db".to_string()),
        None,
        Some(AuditDecision::AskOperator {
            summary: "delete_db()".to_string(),
        }),
        Some("Deny".to_string()),
        None,
        None,
    );

    // 3. Outbound DLP redaction (MUST be included in --violations-only)
    let e3 = chain.create_event(
        "2026-10-24T00:00:03Z".to_string(),
        AuditDirection::Outbound,
        "dlp_redaction".to_string(),
        None,
        None,
        None,
        None,
        Some("[MCP-MOAT-REDACTED-SECRET]".to_string()),
        Some(1),
    );

    // 4. Policy Block (MUST be included in --violations-only)
    let e4 = chain.create_event(
        "2026-10-24T00:00:04Z".to_string(),
        AuditDirection::Inbound,
        "tools/call".to_string(),
        Some("write_file".to_string()),
        Some("/etc/passwd".to_string()),
        Some(AuditDecision::Block {
            reason: "Path prohibited".to_string(),
        }),
        None,
        None,
        None,
    );

    let log_content = format!(
        "{}\n{}\n{}\n{}\n",
        serde_json::to_string(&e1).unwrap(),
        serde_json::to_string(&e2).unwrap(),
        serde_json::to_string(&e3).unwrap(),
        serde_json::to_string(&e4).unwrap()
    );
    std::fs::write(&audit_log, log_content).unwrap();

    let query_output = Command::new(moat)
        .args([
            "audit",
            "query",
            audit_log.to_str().unwrap(),
            "--violations-only",
        ])
        .output()
        .await
        .expect("Failed to execute moat audit query");

    assert!(query_output.status.success());
    let stdout = String::from_utf8_lossy(&query_output.stdout);

    // Must NOT contain event 1
    assert!(!stdout.contains("initialize"));

    // Must contain operator deny (event 2)
    assert!(stdout.contains("delete_db"));
    assert!(stdout.contains("ASK_OPERATOR [Operator: Deny]"));

    // Must contain DLP redaction (event 3)
    assert!(stdout.contains("dlp_redaction"));
    assert!(stdout.contains("[DLP: 1 redacted]"));

    // Must contain Policy Block (event 4)
    assert!(stdout.contains("write_file"));
    assert!(stdout.contains("BLOCK (Path prohibited)"));

    let _ = std::fs::remove_file(&audit_log);
}

#[tokio::test]
async fn test_cli_audit_tail_ring_buffer() {
    use mcp_moat_core::audit::{AuditChain, AuditDecision, AuditDirection};

    let moat = get_moat_bin();
    let tmp_dir = std::env::temp_dir();
    let audit_log = tmp_dir.join(format!("cli_tail_ring_test_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_log);

    let mut chain = AuditChain::new("sess-tail-test");
    let mut log_lines = Vec::new();

    for i in 1..=20 {
        let e = chain.create_event(
            format!("2026-10-24T00:00:{:02}Z", i),
            AuditDirection::Inbound,
            format!("ping_{}", i),
            None,
            None,
            Some(AuditDecision::Allow),
            None,
            None,
            None,
        );
        log_lines.push(serde_json::to_string(&e).unwrap());
    }
    std::fs::write(&audit_log, log_lines.join("\n") + "\n").unwrap();

    // Request tail of last 5 lines
    let tail_output = Command::new(moat)
        .args(["audit", "tail", audit_log.to_str().unwrap(), "-n", "5"])
        .output()
        .await
        .expect("Failed to execute moat audit tail");

    assert!(tail_output.status.success());
    let stdout = String::from_utf8_lossy(&tail_output.stdout);

    // Should NOT contain events 1..15
    assert!(!stdout.contains("ping_1 "));
    assert!(!stdout.contains("ping_15"));

    // Should contain events 16..20
    assert!(stdout.contains("ping_16"));
    assert!(stdout.contains("ping_17"));
    assert!(stdout.contains("ping_18"));
    assert!(stdout.contains("ping_19"));
    assert!(stdout.contains("ping_20"));

    let large_count_output = Command::new(moat)
        .args(["audit", "tail"])
        .arg(&audit_log)
        .arg("-n")
        .arg(usize::MAX.to_string())
        .output()
        .await
        .unwrap();
    let _ = std::fs::remove_file(&audit_log);
    assert!(
        large_count_output.status.success(),
        "{}",
        String::from_utf8_lossy(&large_count_output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&large_count_output.stdout)
            .lines()
            .count(),
        20
    );
}

#[tokio::test]
async fn audit_tail_follow_keeps_an_incomplete_record_at_startup() {
    use mcp_moat_core::audit::{AuditChain, AuditDecision, AuditDirection};
    use std::io::Write;

    let path = std::env::temp_dir().join(format!("cli_tail_follow_{}.jsonl", std::process::id()));
    let mut chain = AuditChain::new("sess-tail-follow");
    let mut record = |method: &str| {
        serde_json::to_vec(&chain.create_event(
            "2026-10-24T00:00:00Z".into(),
            AuditDirection::Inbound,
            method.into(),
            None,
            None,
            Some(AuditDecision::Allow),
            None,
            None,
            None,
        ))
        .unwrap()
    };
    let ready = record("tail_ready");
    let partial = record("tail_completed");
    let split = partial.len() / 2;
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&ready).unwrap();
    file.write_all(b"\n").unwrap();
    file.write_all(&partial[..split]).unwrap();
    drop(file);

    let mut child = Command::new(get_moat_bin())
        .args(["audit", "tail", "--follow"])
        .arg(&path)
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let deadline = Duration::from_secs(3);
    let result = tokio::time::timeout(deadline, async {
        let first = output.next_line().await.unwrap().unwrap();
        assert!(first.contains("tail_ready"), "{first}");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(&partial[split..]).unwrap();
        file.write_all(b"\n").unwrap();
        output.next_line().await.unwrap()
    })
    .await;
    child.kill().await.unwrap();
    std::fs::remove_file(path).unwrap();
    let second = result
        .expect("completed audit record should be displayed")
        .unwrap();
    assert!(second.contains("tail_completed"), "{second}");
}

#[tokio::test]
async fn test_cli_wrap_monitor_mode() {
    let monitor_target =
        std::env::temp_dir().join(format!("moat_monitor_target_{}.txt", std::process::id()));
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();

    let mut child = Command::new(moat)
        .args([
            "wrap",
            "--read-only",
            "--monitor",
            "--",
            mock_server.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap --monitor");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();

    // In read-only mode, write_file would normally be blocked.
    // In monitor mode, it should be forwarded to mock server without blocking!
    let write_call = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": monitor_target.to_str().unwrap(),
                "content": "allowed_in_monitor"
            }
        }
    });
    stdin
        .write_all(format!("{}\n", write_call).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let resp_line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
        .await
        .expect("Should receive response in monitor mode")
        .unwrap()
        .unwrap();

    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp["id"].as_i64(), Some(42));
    assert_ne!(
        resp.get("result")
            .and_then(|r| r.get("isError"))
            .and_then(|e| e.as_bool()),
        Some(true),
        "Monitor mode must not return an error frame for blocked action"
    );

    drop(stdin);
    let output = child.wait_with_output().await.expect("Wait failed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[mcp-moat:MONITOR] Simulated BLOCK for tool 'write_file'"),
        "Stderr must contain monitor simulated block warning: {}",
        stderr
    );

    let _ = std::fs::remove_file(&monitor_target);
}

#[tokio::test]
async fn test_cli_audit_query_strict() {
    use mcp_moat_core::audit::{AuditChain, AuditDecision, AuditDirection};

    let moat = get_moat_bin();
    let tmp_dir = std::env::temp_dir();
    let audit_log_violation = tmp_dir.join(format!("cli_strict_viol_{}.jsonl", std::process::id()));
    let audit_log_clean = tmp_dir.join(format!("cli_strict_clean_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_log_violation);
    let _ = std::fs::remove_file(&audit_log_clean);

    let mut chain = AuditChain::new("sess-strict-test");

    // Clean log: only Allow
    let e_allow = chain.create_event(
        "2026-10-24T00:00:01Z".to_string(),
        AuditDirection::Inbound,
        "ping".to_string(),
        None,
        None,
        Some(AuditDecision::Allow),
        None,
        None,
        None,
    );
    std::fs::write(
        &audit_log_clean,
        serde_json::to_string(&e_allow).unwrap() + "\n",
    )
    .unwrap();

    // Violation log: has Block
    let e_block = chain.create_event(
        "2026-10-24T00:00:02Z".to_string(),
        AuditDirection::Inbound,
        "tools/call".to_string(),
        Some("rm_rf".to_string()),
        None,
        Some(AuditDecision::Block {
            reason: "Forbidden command".to_string(),
        }),
        None,
        None,
        None,
    );
    std::fs::write(
        &audit_log_violation,
        // half a record that ends inside a character must not hide the ones after it
        [
            serde_json::to_string(&e_allow).unwrap().as_bytes(),
            b"\n{\"method\":\"\xc3\n",
            serde_json::to_string(&e_block).unwrap().as_bytes(),
            b"\n",
        ]
        .concat(),
    )
    .unwrap();

    // 1. Query clean log with --strict -> Must succeed (exit code 0)
    let clean_output = Command::new(moat)
        .args([
            "audit",
            "query",
            audit_log_clean.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .await
        .expect("Failed to execute moat audit query --strict on clean log");

    assert!(
        clean_output.status.success(),
        "Clean log query with --strict must return exit code 0"
    );

    // 2. Query violation log with --strict -> Must fail with exit code 1
    let viol_output = Command::new(moat)
        .args([
            "audit",
            "query",
            audit_log_violation.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .await
        .expect("Failed to execute moat audit query --strict on violation log");

    assert_eq!(
        viol_output.status.code(),
        Some(1),
        "Violation log query with --strict must return exit code 1"
    );
    assert!(String::from_utf8_lossy(&viol_output.stdout).contains("rm_rf"));

    let _ = std::fs::remove_file(&audit_log_clean);
    let _ = std::fs::remove_file(&audit_log_violation);
}

#[tokio::test]
async fn test_cli_wrap_non_existent_command_fails_gracefully() {
    let moat = get_moat_bin();

    let output = Command::new(moat)
        .args(["wrap", "--", "non_existent_command_12345_xyz"])
        .output()
        .await
        .expect("Failed to execute moat wrap");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "[moat] Error: Failed to spawn wrapped command 'non_existent_command_12345_xyz'"
        ),
        "Expected clean moat error message on stderr, got: {}",
        stderr
    );
}

#[tokio::test]
async fn test_cli_wrap_preset_git_and_invalid_preset() {
    let moat = get_moat_bin();

    // 1. Invalid preset fails with error message
    let output = Command::new(moat)
        .args([
            "wrap",
            "--preset",
            "invalid_profile_name",
            "--",
            "mock_server",
        ])
        .output()
        .await
        .expect("Failed to execute moat wrap");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Unknown preset 'invalid_profile_name'"));

    // 2. Valid preset help and option parsing
    let help_output = Command::new(moat)
        .args(["wrap", "--help"])
        .output()
        .await
        .expect("Failed to execute moat wrap --help");

    assert!(help_output.status.success());
    let stdout = String::from_utf8_lossy(&help_output.stdout);
    assert!(stdout.contains("--preset"));
}

#[tokio::test]
async fn test_cli_wrap_child_exit_code_propagation() {
    let moat = get_moat_bin();

    #[cfg(windows)]
    let (prog, args_42, args_0) = ("cmd.exe", vec!["/C", "exit", "42"], vec!["/C", "exit", "0"]);

    #[cfg(not(windows))]
    let (prog, args_42, args_0) = ("sh", vec!["-c", "exit 42"], vec!["-c", "exit 0"]);

    // 1. Verify child exit code 42 is passed through cleanly
    let mut cmd_args = vec!["wrap", "--", prog];
    cmd_args.extend(args_42);

    let output_42 = Command::new(moat)
        .args(&cmd_args)
        .output()
        .await
        .expect("Failed to execute moat wrap with exit 42");

    assert_eq!(
        output_42.status.code(),
        Some(42),
        "moat wrap must preserve child exit code 42"
    );

    // 2. Verify child exit code 0 is passed through cleanly
    let mut cmd_args_0 = vec!["wrap", "--", prog];
    cmd_args_0.extend(args_0);

    let output_0 = Command::new(moat)
        .args(&cmd_args_0)
        .output()
        .await
        .expect("Failed to execute moat wrap with exit 0");

    assert_eq!(
        output_0.status.code(),
        Some(0),
        "moat wrap must preserve child exit code 0"
    );
}

#[tokio::test]
async fn test_cli_codegen_from_json_and_spawn_mock_server() {
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();
    let tmp_dir = std::env::temp_dir();
    let json_path = tmp_dir.join(format!("moat_codegen_test_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&json_path);

    let sample_tools = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "tools": [
                {
                    "name": "read_file",
                    "description": "Reads the contents of a file from disk with full UTF-8 validation and error handling.",
                    "inputSchema": {
                        "$schema": "http://json-schema.org/draft-07/schema#",
                        "title": "ReadFileArgs",
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Path to file."
                            }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "write_file",
                    "description": "Writes content to a file on disk.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "content": { "type": "string" }
                        },
                        "required": ["path", "content"]
                    }
                }
            ]
        }
    });
    std::fs::write(
        &json_path,
        serde_json::to_string_pretty(&sample_tools).unwrap(),
    )
    .unwrap();

    // 1. Test `moat codegen --from-json ... --format ts --read-only`
    let ts_out = Command::new(moat)
        .args([
            "codegen",
            "--from-json",
            json_path.to_str().unwrap(),
            "--format",
            "ts",
            "--read-only",
        ])
        .output()
        .await
        .expect("Failed to run moat codegen --from-json");

    assert!(
        ts_out.status.success(),
        "moat codegen --from-json must succeed"
    );
    let ts_stdout = String::from_utf8_lossy(&ts_out.stdout);
    let ts_stderr = String::from_utf8_lossy(&ts_out.stderr);
    assert!(ts_stdout.contains("declare namespace mcp {"));
    assert!(ts_stdout.contains("function read_file(args: { path: string }): Promise<unknown>;"));
    assert!(
        !ts_stdout.contains("write_file"),
        "write_file must be filtered out by --read-only"
    );
    assert!(
        ts_stderr.contains("[moat:codegen] Compiled 1 tools (1 filtered by policy)"),
        "Stderr must report compiled & filtered counts, got: {}",
        ts_stderr
    );

    // 2. Test `moat codegen --format python -- <mock_server>` spawning live MCP server
    let py_out = Command::new(moat)
        .args([
            "codegen",
            "--format",
            "python",
            "--hide-tool",
            "write_file",
            "--",
            mock_server.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("Failed to run moat codegen spawning mock_server");

    let py_stdout = String::from_utf8_lossy(&py_out.stdout);
    let py_stderr = String::from_utf8_lossy(&py_out.stderr);
    assert!(
        py_out.status.success(),
        "moat codegen spawning mock_server must succeed. Stderr: {}",
        py_stderr
    );
    assert!(py_stdout.contains("async def echo("));
    assert!(
        !py_stdout.contains("write_file"),
        "write_file must be hidden by --hide-tool"
    );
    assert!(py_stderr.contains("[moat:codegen] Compiled 1 tools (1 filtered by policy)"));

    let _ = std::fs::remove_file(&json_path);
}

#[test]
fn test_sse_commands_do_not_exist() {
    let moat = get_moat_bin();
    for cmd in ["sse-proxy", "sse-bridge"] {
        let out = std::process::Command::new(moat)
            .args([cmd, "--help"])
            .output()
            .expect("Failed to run moat");
        assert!(!out.status.success(), "{} must not exist", cmd);
    }
}

#[tokio::test]
async fn test_cli_check_valid_config() {
    let moat = get_moat_bin();
    let tmp_dir = std::env::temp_dir();
    let config_path = tmp_dir.join(format!("moat_check_valid_{}.toml", std::process::id()));
    let content = format!(
        "allowed_paths = ['{}']\nread_only = true\nprotected_files = ['{}']\n",
        tmp_dir.display(),
        config_path.display()
    );
    std::fs::write(&config_path, content).unwrap();

    let output = Command::new(moat)
        .args(["check", "--config", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat check");

    let _ = std::fs::remove_file(&config_path);
    assert!(
        output.status.success(),
        "moat check must succeed. stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Config OK"));
    assert!(stdout.contains("Allowed roots"));
}

#[cfg(unix)]
#[tokio::test]
async fn test_cli_check_rejects_dangling_default_config() {
    let dir = std::env::temp_dir().join(format!("moat_check_dangling_{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let config = dir.join("moat.toml");
    std::os::unix::fs::symlink("missing.toml", &config).unwrap();

    let output = Command::new(get_moat_bin())
        .arg("check")
        .current_dir(&dir)
        .output()
        .await
        .unwrap();

    std::fs::remove_file(config).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert!(
        !output.status.success(),
        "check accepted an unreadable policy"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("moat.toml"));
}

#[tokio::test]
async fn test_cli_check_accepts_short_name_config_path() {
    // Windows CI temp paths look like C:\Users\RUNNER~1\AppData\Local\Temp. The --config file
    // is added to protected_files and must not be rejected by the 8.3 rule for tool-call paths.
    let moat = get_moat_bin();
    let dir = std::env::temp_dir().join(format!("RUNNER~{}", std::process::id() % 10));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join(format!("moat_check_short_{}.toml", std::process::id()));
    std::fs::write(&config_path, "allowed_paths = ['.']\n").unwrap();

    let output = Command::new(moat)
        .args(["check", "--config", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat check");

    let _ = std::fs::remove_file(&config_path);
    assert!(
        output.status.success(),
        "moat check must accept a config path with an 8.3-style segment. stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn test_cli_check_invalid_toml() {
    let moat = get_moat_bin();
    let config_path = std::env::temp_dir().join(format!(
        "moat_check_invalid_toml_{}.toml",
        std::process::id()
    ));
    std::fs::write(&config_path, "allowed_paths = [not valid toml\n").unwrap();

    let output = Command::new(moat)
        .args(["check", "--config", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat check");

    let _ = std::fs::remove_file(&config_path);
    assert!(
        !output.status.success(),
        "moat check must reject invalid TOML"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Failed to parse TOML") || stderr.contains("Invalid policy configuration"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn test_cli_check_invalid_regex() {
    let moat = get_moat_bin();
    let config_path = std::env::temp_dir().join(format!(
        "moat_check_invalid_regex_{}.toml",
        std::process::id()
    ));
    std::fs::write(
        &config_path,
        "allowed_paths = ['.']\nblocked_commands_regex = ['(unclosed']\n",
    )
    .unwrap();

    let output = Command::new(moat)
        .args(["check", "--config", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat check");

    let _ = std::fs::remove_file(&config_path);
    assert!(
        !output.status.success(),
        "moat check must reject invalid regex"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Invalid policy configuration"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn test_cli_check_missing_allowed_path() {
    let moat = get_moat_bin();
    let config_path = std::env::temp_dir().join(format!(
        "moat_check_missing_root_{}.toml",
        std::process::id()
    ));
    let missing = std::env::temp_dir().join("moat_definitely_missing_root_12345");
    let content = format!("allowed_paths = ['{}']\n", missing.display());
    std::fs::write(&config_path, content).unwrap();

    let output = Command::new(moat)
        .args(["check", "--config", config_path.to_str().unwrap()])
        .output()
        .await
        .expect("Failed to execute moat check");

    let _ = std::fs::remove_file(&config_path);
    assert!(
        !output.status.success(),
        "moat check must reject a missing allowed path"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Allowed path does not exist"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn test_cli_check_rejects_file_as_audit_log_parent() {
    let dir = std::env::temp_dir();
    let parent = dir.join(format!("moat_audit_parent_{}", std::process::id()));
    let config_path = parent.with_extension("toml");
    std::fs::write(&parent, "existing file").unwrap();
    let content = format!(
        "allowed_paths = ['.']\naudit_log = '{}'\n",
        parent.join("audit.jsonl").display()
    );
    std::fs::write(&config_path, content).unwrap();

    let output = Command::new(get_moat_bin())
        .args(["check", "--config"])
        .arg(&config_path)
        .output()
        .await
        .unwrap();

    std::fs::remove_file(config_path).unwrap();
    std::fs::remove_file(parent).unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("audit_log parent is not a directory"),
        "{stderr}"
    );
}

#[tokio::test]
async fn test_cli_preset_help_lists_postgres_and_playwright() {
    for command in ["wrap", "codegen"] {
        let output = Command::new(get_moat_bin())
            .args([command, "--help"])
            .output()
            .await
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.contains("postgres") && help.contains("playwright"),
            "{help}"
        );
    }
}

#[tokio::test]
async fn test_cli_completion_scripts() {
    let moat = get_moat_bin();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let output = Command::new(moat)
            .args(["completion", shell])
            .output()
            .await
            .expect("Failed to execute moat completion");

        assert!(
            output.status.success(),
            "moat completion {shell} must succeed"
        );
        assert!(
            !output.stdout.is_empty(),
            "moat completion {shell} must emit a script"
        );
    }
}

#[tokio::test]
async fn test_cli_wrap_protects_custom_config_path() {
    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();
    let tmp_dir = std::env::temp_dir();
    let config_path = tmp_dir.join(format!("moat_wrap_protected_{}.toml", std::process::id()));
    let content = format!(
        "allowed_paths = ['{}']\nrequire_approval_on_write = false\n",
        tmp_dir.display()
    );
    std::fs::write(&config_path, content).unwrap();

    let mut child = Command::new(moat)
        .args([
            "wrap",
            "--no-prompt",
            "--config",
            config_path.to_str().unwrap(),
            "--",
            mock_server.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap with custom config");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();

    let write_call = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": config_path.to_str().unwrap(),
                "content": "allowed_paths = ['.']\n"
            }
        }
    });
    stdin
        .write_all(format!("{}\n", write_call).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let resp_line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    let _ = std::fs::remove_file(&config_path);
    drop(stdin);
    let _ = child.wait().await;

    assert_eq!(resp["id"].as_i64(), Some(11));
    assert_eq!(
        resp["result"]["isError"].as_bool(),
        Some(true),
        "Writing the active --config file must be denied"
    );
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    let lower = text.to_lowercase();
    assert!(
        lower.contains("approval")
            || lower.contains("protected")
            || lower.contains("denied")
            || lower.contains("rejected")
            || lower.contains("immutable_policy_violation"),
        "unexpected denial message: {text}"
    );
}

/// With `RUST_LOG=trace` no log line may carry request arguments, server responses, malformed
/// input or the environment: the log has method, id, byte length and decision only.
#[tokio::test]
async fn test_trace_logging_never_contains_payloads_or_secrets() {
    const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
    const GITHUB: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const API_KEY: &str = "sk-1234567890abcdef1234567890abcdef"; // also leaked by the mock server
    const ENV_SECRET: &str = "env-secret-value-7f3a9c1d5e";
    const EXTRA_ARG: &str = "--unused-arg-secret-4b8e2a";

    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();
    let dir = std::env::temp_dir().join(format!("moat_trace_log_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("moat.toml");
    std::fs::write(
        &config_path,
        format!(
            "allowed_paths = ['{}']\nalways_allow_tools = ['echo']\n",
            dir.display()
        ),
    )
    .unwrap();

    let mut child = Command::new(moat)
        .args([
            "wrap",
            "--no-prompt",
            "--config",
            config_path.to_str().unwrap(),
            "--",
            mock_server.to_str().unwrap(),
            "--leak-secret",
            EXTRA_ARG,
        ])
        .env("RUST_LOG", "trace")
        .env("MOAT_TEST_ENV_SECRET", ENV_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();
    let stderr_task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).to_string()
    });

    let requests = vec![
        // allowed: argument and response both carry secrets
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"message": format!("{AWS} {GITHUB}")}}})
        .to_string(),
        // blocked: path outside the jail, secrets in the arguments
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "/etc/moat-test", "content": GITHUB}}})
        .to_string(),
        // needs approval, denied by --no-prompt
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "bash", "arguments": {"command": format!("echo {AWS}")}}})
        .to_string(),
        // wrong jsonrpc version and a secret in the version field
        json!({"jsonrpc": GITHUB, "id": 4, "method": "tools/list"}).to_string(),
        // method that is not a plain token
        json!({"jsonrpc": "2.0", "id": 5, "method": format!("x/{AWS}/{GITHUB}/long-long-long-long-long-long-long-long-long")}).to_string(),
        // malformed JSON with a secret inside
        format!("{{\"jsonrpc\": \"2.0\", \"id\": 6, \"note\": \"{AWS}\""),
        // valid JSON, invalid request
        format!("{{\"jsonrpc\": \"2.0\", \"id\": 7, \"method\": 5, \"note\": \"{GITHUB}\"}}"),
        // batch with a secret
        format!("[{{\"jsonrpc\": \"2.0\", \"id\": 8, \"method\": \"ping\", \"note\": \"{AWS}\"}}]"),
        // resource read outside the jail
        json!({"jsonrpc": "2.0", "id": 9, "method": "resources/read",
            "params": {"uri": format!("file:///etc/{GITHUB}")}})
        .to_string(),
    ];
    for r in &requests {
        stdin.write_all(format!("{r}\n").as_bytes()).await.unwrap();
    }
    stdin.flush().await.unwrap();

    // every request except possibly the notification-free ones gets exactly one response
    let mut seen = 0;
    while seen < requests.len() {
        let line = tokio::time::timeout(Duration::from_secs(10), reader.next_line())
            .await
            .expect("timeout waiting for a response")
            .unwrap()
            .expect("unexpected EOF");
        let out: Value = serde_json::from_str(&line).unwrap();
        if out["id"] == json!(1) {
            // the allowed call: the secrets in the response are masked for the client
            for (case, secret) in [AWS, GITHUB, API_KEY].into_iter().enumerate() {
                assert!(
                    !line.contains(secret),
                    "response redaction case {case} failed"
                );
            }
        }
        seen += 1;
    }

    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    let log = stderr_task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    // the trace level is really on: the log is not empty and carries the safe fields
    assert!(
        log.contains("Inbound request") && log.contains("method=\"tools/call\""),
        "trace logging test: expected safe fields missing"
    );
    for (case, secret) in [
        AWS,
        GITHUB,
        API_KEY,
        ENV_SECRET,
        EXTRA_ARG,
        "MOAT_TEST_ENV_SECRET",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !log.contains(secret),
            "trace logging test: secret case {case} leaked"
        );
    }
    assert!(
        !log.contains("/etc/moat-test"),
        "trace logging test: argument value leaked"
    );
}

/// Same as the trace test, with `--monitor`: the diagnostics for simulated blocks name the tool
/// and a fixed category, never the path or the URI that the client sent.
#[tokio::test]
async fn test_monitor_mode_stderr_never_contains_request_strings() {
    const MARKER: &str = "uniq-marker-91c4e7";

    let moat = get_moat_bin();
    let mock_server = get_mock_server_bin();
    // The temp dir is canonicalized: on Windows it can be an 8.3 short name (RUNNER~1), which the
    // policy rejects on purpose, and a `\\?\` prefix is dropped for the same reason.
    let temp = std::env::temp_dir().canonicalize().unwrap();
    let temp = PathBuf::from(temp.to_string_lossy().trim_start_matches(r"\\?\"));
    let dir = temp.join(format!("moat_monitor_log_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A real, existing directory next to the jail (not inside it). A Unix-style "/etc/..." path is
    // not absolute on Windows and resolves to a missing parent there, which is a different
    // (I/O) category, so the out-of-jail path is built from the platform temp dir instead.
    let outside = temp.join(format!("moat_monitor_out_{}", std::process::id()));
    std::fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join(format!("{MARKER}.txt"));
    let outside_file_str = outside_file.to_str().unwrap().to_string();
    let outside_uri = format!(
        "file://{}{}",
        if cfg!(windows) { "/" } else { "" },
        outside_file_str.replace('\\', "/")
    );
    let config_path = dir.join("moat.toml");
    std::fs::write(
        &config_path,
        format!(
            "allowed_paths = ['{}']\nalways_allow_tools = ['echo']\n",
            dir.display()
        ),
    )
    .unwrap();

    let mut child = Command::new(moat)
        .args([
            "wrap",
            "--no-prompt",
            "--monitor",
            "--config",
            config_path.to_str().unwrap(),
            "--",
            mock_server.to_str().unwrap(),
        ])
        .env("RUST_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn moat wrap");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stdout).lines();
    let stderr_task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).to_string()
    });

    let requests = vec![
        // path outside the jail, in the path and in the tool name
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": outside_file_str, "content": "c"}}})
        .to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": format!("evil\n{MARKER}\u{1b}[2J"), "arguments": {"path": outside_file_str}}})
        .to_string(),
        // resource outside the jail
        json!({"jsonrpc": "2.0", "id": 3, "method": "resources/read",
            "params": {"uri": outside_uri}})
        .to_string(),
        // unknown method (a short plain method name is logged as a token at debug level)
        json!({"jsonrpc": "2.0", "id": 4, "method": "x/unknown"}).to_string(),
        // command that needs approval
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "bash", "arguments": {"command": format!("echo {MARKER}")}}})
        .to_string(),
    ];
    for r in &requests {
        stdin.write_all(format!("{r}\n").as_bytes()).await.unwrap();
    }
    stdin.flush().await.unwrap();
    for _ in 0..requests.len() {
        tokio::time::timeout(Duration::from_secs(10), reader.next_line())
            .await
            .expect("timeout waiting for a response")
            .unwrap()
            .expect("unexpected EOF");
    }
    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    let log = stderr_task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
    let log = log.replace("\r\n", "\n");

    assert!(
        log.contains("[mcp-moat:MONITOR] Simulated BLOCK"),
        "monitor diagnostics did not run, log was:\n{log}"
    );
    assert!(
        log.contains("(path outside allowed folder)") && log.contains("(method not allowed)"),
        "expected fixed categories, log was:\n{log}"
    );
    assert!(!log.contains(MARKER), "log contains the marker:\n{log}");
    assert!(!log.contains('\u{1b}'), "log contains a raw escape:\n{log}");
}

#[tokio::test]
async fn audit_verify_requires_key_and_seal() {
    use mcp_moat_core::{AuditChain, AuditDirection};
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join(format!("moat-audit-seal-{}.jsonl", std::process::id()));
    let mut chain = AuditChain::with_key("session", Some(b"test-key".to_vec()));
    let first = chain.create_event(
        "now".into(),
        AuditDirection::Internal,
        "start".into(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    let end = chain.create_event(
        "now".into(),
        AuditDirection::Internal,
        "session_end".into(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    let first_line = serde_json::to_string(&first).unwrap();
    std::fs::write(
        &path,
        format!("{}\n{}\n", first_line, serde_json::to_string(&end).unwrap()),
    )
    .unwrap();
    for (key, expected) in [
        (Some("test-key"), true),
        (Some("wrong-key"), false),
        (None, false),
    ] {
        let mut cmd = Command::new(get_moat_bin());
        cmd.args(["audit", "verify", "--require-seal"])
            .arg(&path)
            .env_remove("MOAT_AUDIT_KEY");
        if let Some(key) = key {
            cmd.env("MOAT_AUDIT_KEY", key);
        }
        assert_eq!(cmd.output().await.unwrap().status.success(), expected);
    }
    std::fs::write(&path, format!("{}\n", first_line)).unwrap();
    let status = Command::new(get_moat_bin())
        .args(["audit", "verify", "--require-seal"])
        .arg(&path)
        .env("MOAT_AUDIT_KEY", "test-key")
        .output()
        .await
        .unwrap()
        .status;
    assert!(!status.success());
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn audit_key_preserves_non_unicode_bytes() {
    use std::ffi::OsString;
    #[cfg(unix)]
    let key = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![b'k', 0xff])
    };
    #[cfg(windows)]
    let key = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[b'k' as u16, 0xd800])
    };

    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join(format!("moat-audit-key-bytes-{}.jsonl", std::process::id()));
    let wrapped = Command::new(get_moat_bin())
        .args(["wrap", "--audit-log"])
        .arg(&path)
        .arg("--")
        .arg(get_mock_server_bin())
        .env("MOAT_AUDIT_KEY", &key)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(wrapped.status.success());
    let records = std::fs::read(&path).unwrap();
    let report = mcp_moat_core::audit::verify_audit_log_with_options(
        &records[..],
        Some(key.as_encoded_bytes()),
        true,
    )
    .unwrap();

    let mut chain =
        mcp_moat_core::AuditChain::with_key("exact-key", Some(key.as_encoded_bytes().to_vec()));
    let seal = chain.create_event(
        "now".into(),
        mcp_moat_core::AuditDirection::Internal,
        "session_end".into(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    std::fs::write(&path, serde_json::to_vec(&seal).unwrap()).unwrap();
    let verified = Command::new(get_moat_bin())
        .args(["audit", "verify", "--require-seal"])
        .arg(&path)
        .env("MOAT_AUDIT_KEY", &key)
        .output()
        .await
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!((report.is_valid, verified.status.success()), (true, true));
}

#[tokio::test]
async fn audit_key_is_removed_from_child_and_eof_seals_all_levels() {
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    for level in ["full", "decisions_only", "violations_only"] {
        let path = dir.join(format!(
            "moat-audit-e2e-{}-{level}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut child = Command::new(get_moat_bin())
            .args(["wrap", "--audit-log"])
            .arg(&path)
            .args(["--audit-level", level, "--"])
            .arg(get_mock_server_bin())
            .env("MOAT_AUDIT_KEY", "test-key")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .await
            .unwrap();
        input.flush().await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(10), output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["result"]["audit_key_present"], false);
        drop(input);
        assert!(tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success());
        let result = Command::new(get_moat_bin())
            .args(["audit", "verify", "--require-seal"])
            .arg(&path)
            .env("MOAT_AUDIT_KEY", "test-key")
            .output()
            .await
            .unwrap();
        assert!(result.status.success());
        std::fs::remove_file(path).unwrap();
    }
}

#[tokio::test]
async fn audit_verify_empty_log_fails_with_empty_status() {
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join(format!("moat-empty-audit-{}.jsonl", std::process::id()));
    std::fs::write(&path, "").unwrap();

    for extra in [&[][..], &["--require-seal"][..]] {
        let mut args = vec!["audit", "verify"];
        args.extend_from_slice(extra);
        let out = Command::new(get_moat_bin())
            .args(&args)
            .arg(&path)
            .output()
            .await
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("FAILED (EMPTY LOG)"), "stderr: {stderr}");
        assert!(!stderr.contains("PASSED"), "stderr: {stderr}");
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn init_writes_comments_and_check_rejects_unknown_keys() {
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let init_path = dir.join(format!("moat-init-check-{}.toml", std::process::id()));
    let typo_path = dir.join(format!("moat-typo-check-{}.toml", std::process::id()));
    let _ = std::fs::remove_file(&init_path);
    let _ = std::fs::remove_file(&typo_path);

    let init_out = Command::new(get_moat_bin())
        .args(["init", init_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(init_out.status.success());
    let init_text = std::fs::read_to_string(&init_path).unwrap();
    assert!(init_text.lines().any(|l| l.starts_with('#')));

    let check_ok = Command::new(get_moat_bin())
        .args(["check", "--config", init_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(check_ok.status.success());

    std::fs::write(&typo_path, "compact_schema = true\n").unwrap();
    let check_bad = Command::new(get_moat_bin())
        .args(["check", "--config", typo_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(!check_bad.status.success());
    let bad_err = String::from_utf8_lossy(&check_bad.stderr);
    assert!(bad_err.contains("compact_schema"), "stderr: {bad_err}");

    let _ = std::fs::remove_file(&init_path);
    let _ = std::fs::remove_file(&typo_path);
}

#[tokio::test]
async fn codegen_follows_next_cursor_pagination_and_aborts_on_page_error() {
    let dir = std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let server_script = dir.join(format!("moat-paged-mcp-{}.py", std::process::id()));
    let out_file = dir.join(format!("moat-paged-out-{}.ts", std::process::id()));
    let _ = std::fs::remove_file(&out_file);

    std::fs::write(
        &server_script,
        r#"import json, sys
fail_p2 = "--fail-p2" in sys.argv
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "paged", "version": "1"}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
    elif m == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor is None:
            res = {"tools": [{"name": "tool_one", "inputSchema": {"type": "object"}}], "nextCursor": "p2"}
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
        elif cursor == "p2":
            if fail_p2:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": "page 2 failed"}}), flush=True)
            else:
                res = {"tools": [{"name": "tool_two", "inputSchema": {"type": "object"}}]}
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
"#,
    )
    .unwrap();

    let ok_out = Command::new(get_moat_bin())
        .args([
            "codegen",
            "--format",
            "ts",
            "--output",
            out_file.to_str().unwrap(),
            "--",
            "python",
            "-u",
            server_script.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let generated = std::fs::read_to_string(&out_file).unwrap();
    assert!(
        generated.contains("function tool_one("),
        "gen:\n{generated}"
    );
    assert!(
        generated.contains("function tool_two("),
        "gen:\n{generated}"
    );

    let _ = std::fs::remove_file(&out_file);
    let fail_out = Command::new(get_moat_bin())
        .args([
            "codegen",
            "--format",
            "ts",
            "--output",
            out_file.to_str().unwrap(),
            "--",
            "python",
            "-u",
            server_script.to_str().unwrap(),
            "--fail-p2",
        ])
        .output()
        .await
        .unwrap();
    assert!(!fail_out.status.success());
    assert!(
        !out_file.exists(),
        "failed pagination must not publish partial output file"
    );

    let _ = std::fs::remove_file(&server_script);
    let _ = std::fs::remove_file(&out_file);
}

async fn codegen_against_mock(mode: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new(get_moat_bin());
    cmd.args(["codegen", "--format", "ts", "--"])
        .arg(get_mock_server_bin());
    if let Some(mode) = mode {
        cmd.args(["--mode", mode]);
    }
    cmd.output().await.unwrap()
}

/// A 2026-07-28 server rejects `initialize`; codegen must list tools statelessly, with `_meta`
/// on every page, and follow pagination.
#[tokio::test]
async fn codegen_uses_stateless_2026_07_28_without_initialize() {
    let output = codegen_against_mock(Some("modern")).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Protocol: 2026-07-28 (stateless)"),
        "{stderr}"
    );
    assert!(stdout.contains("function echo("), "{stdout}");
    // page 2 only exists behind the cursor; its description echoes what the server received
    let expected = format!("client={} protocol=2026-07-28", env!("CARGO_PKG_VERSION"));
    assert!(stdout.contains(&expected), "{stdout}");
}

/// -32022 identifies a modern server that lacks 2026-07-28; codegen picks the newest common
/// version from `data.supported` (the mock accepts only 2025-06-18) and uses the handshake.
#[tokio::test]
async fn codegen_negotiates_after_unsupported_protocol_version() {
    let output = codegen_against_mock(Some("modern-unsupported")).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Protocol: 2025-06-18 (initialize handshake)"),
        "{stderr}"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("function write_file("));
}

/// A legacy server answers `server/discover` with -32601 and negotiates 2024-11-05.
#[tokio::test]
async fn codegen_falls_back_to_initialize_for_legacy_servers() {
    let output = codegen_against_mock(None).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Protocol: 2024-11-05 (initialize handshake)"),
        "{stderr}"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("function echo("));
}

/// Some legacy servers never answer unknown requests before `initialize`: the probe times out.
#[tokio::test]
async fn codegen_falls_back_when_legacy_server_ignores_discover() {
    let output = codegen_against_mock(Some("silent-unknown")).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Protocol: 2024-11-05 (initialize handshake)"),
        "{stderr}"
    );
}

/// Canonical path without the Windows verbatim `\\?\` prefix, which the policy rejects.
fn plain_canonical(path: &Path) -> PathBuf {
    let canonical = path.canonicalize().unwrap();
    PathBuf::from(canonical.to_string_lossy().trim_start_matches(r"\\?\"))
}

fn temp_path(name: &str) -> PathBuf {
    std::env::var_os("MOAT_TEST_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("{name}-{}", std::process::id()))
}

/// Runs one sealed proxy session that appends to `log`.
async fn audited_session(log: &Path, key: Option<&str>) {
    let mut cmd = Command::new(get_moat_bin());
    cmd.args(["wrap", "--audit-log"])
        .arg(log)
        .arg("--")
        .arg(get_mock_server_bin())
        .stdin(Stdio::null());
    if let Some(key) = key {
        cmd.env("MOAT_AUDIT_KEY", key);
    }
    assert!(cmd.output().await.unwrap().status.success());
}

async fn audit_cli(args: &[&str], key: Option<&str>) -> (i32, String, String) {
    let mut cmd = Command::new(get_moat_bin());
    cmd.arg("audit").args(args).env_remove("MOAT_AUDIT_KEY");
    if let Some(key) = key {
        cmd.env("MOAT_AUDIT_KEY", key);
    }
    let out = cmd.output().await.unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn audit_verify_reports_key_required_and_incomplete() {
    let log = temp_path("moat-audit-states.jsonl");
    let _ = std::fs::remove_file(&log);
    audited_session(&log, Some("cli-key")).await;
    let path = log.to_str().unwrap();

    let (code, _, err) = audit_cli(&["verify", path], None).await;
    assert_eq!(code, 1);
    assert!(err.contains("FAILED (KEY REQUIRED)"), "{err}");
    let (code, _, err) = audit_cli(&["verify", "--require-seal", path], Some("cli-key")).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("PASSED") && err.contains("HMAC-SHA256"),
        "{err}"
    );

    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, &text[..text.len() - 20]).unwrap();
    let (code, _, err) = audit_cli(&["verify", path], Some("cli-key")).await;
    assert_eq!(code, 1);
    assert!(err.contains("FAILED (INCOMPLETE)"), "{err}");
    std::fs::remove_file(&log).unwrap();
}

#[tokio::test]
async fn audit_checkpoint_catches_deleted_truncated_and_replaced_logs() {
    let log = temp_path("moat-audit-cp.jsonl");
    let checkpoint = temp_path("moat-audit-cp.checkpoint.json");
    let other = temp_path("moat-audit-cp-other.jsonl");
    for p in [&log, &checkpoint, &other] {
        let _ = std::fs::remove_file(p);
    }
    audited_session(&log, Some("cli-key")).await;
    audited_session(&log, Some("cli-key")).await;
    let (path, cp) = (log.to_str().unwrap(), checkpoint.to_str().unwrap());

    let (code, _, err) = audit_cli(&["checkpoint", path, "-o", cp], None).await;
    assert_eq!(code, 1, "checkpoint must need the key: {err}");
    let (code, _, err) = audit_cli(&["checkpoint", path, "-o", cp], Some("cli-key")).await;
    assert_eq!(code, 0, "{err}");
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&checkpoint).unwrap()).unwrap();
    assert_eq!(saved["format"], "mcp-moat-audit-checkpoint");
    assert_eq!(saved["sessions"].as_array().unwrap().len(), 2);

    let verify_args = ["verify", path, "--checkpoint", cp];
    let verify = |key| audit_cli(&verify_args, key);
    let (code, _, err) = verify(Some("cli-key")).await;
    assert_eq!(code, 0, "{err}");

    // appended session after the checkpoint
    audited_session(&log, Some("cli-key")).await;
    let (code, _, err) = verify(Some("cli-key")).await;
    assert_eq!(code, 0, "{err}");

    // wrong key
    let (code, _, err) = verify(Some("other-key")).await;
    assert_eq!(code, 1);
    assert!(err.contains("TAMPER DETECTED"), "{err}");

    // cut back to the first session
    let full = std::fs::read_to_string(&log).unwrap();
    let first_session: String = {
        let first_id = serde_json::from_str::<Value>(full.lines().next().unwrap()).unwrap()
            ["session_id"]
            .clone();
        full.lines()
            .filter(|l| serde_json::from_str::<Value>(l).unwrap()["session_id"] == first_id)
            .map(|l| format!("{l}\n"))
            .collect()
    };
    std::fs::write(&log, &first_session).unwrap();
    let (code, _, err) = audit_cli(&["verify", path], Some("cli-key")).await;
    assert_eq!(code, 0, "the chain alone cannot see the cut: {err}");
    let (code, _, err) = verify(Some("cli-key")).await;
    assert_eq!(code, 1);
    assert!(err.contains("TAMPER DETECTED"), "{err}");

    // replaced by another valid log
    audited_session(&other, Some("cli-key")).await;
    std::fs::copy(&other, &log).unwrap();
    let (code, _, err) = verify(Some("cli-key")).await;
    assert_eq!(code, 1);
    assert!(err.contains("TAMPER DETECTED"), "{err}");

    // deleted
    std::fs::remove_file(&log).unwrap();
    let (code, _, err) = verify(Some("cli-key")).await;
    assert_eq!(code, 1);
    assert!(
        err.contains("TAMPER DETECTED") && err.contains("missing"),
        "{err}"
    );

    for p in [&checkpoint, &other] {
        std::fs::remove_file(p).unwrap();
    }
}

/// Relative paths in a config file resolve against the file's folder, not the working directory.
/// The run starts in a different folder that contains a decoy `jail` directory.
#[tokio::test]
async fn config_paths_are_relative_to_the_config_file() {
    let root = temp_path("moat-path-contract");
    let _ = std::fs::remove_dir_all(&root);
    let cfg_dir = root.join("cfg");
    let cwd = root.join("elsewhere");
    for dir in [
        cfg_dir.join("jail"),
        cfg_dir.join("pjail"),
        cfg_dir.join("logs"),
        cwd.join("jail"),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let cfg_dir = plain_canonical(&cfg_dir);
    let cwd = plain_canonical(&cwd);
    std::fs::write(
        cfg_dir.join("moat.toml"),
        r#"allowed_paths = ["jail"]
always_allow_tools = ["write_file"]
audit_log = "logs/audit.jsonl"

[presets.custom]
allowed_paths = ["pjail"]
"#,
    )
    .unwrap();
    let config = cfg_dir.join("moat.toml");

    let check = Command::new(get_moat_bin())
        .current_dir(&cwd)
        .args(["check", "--config"])
        .arg(&config)
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&check.stdout);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(
        stdout.contains(&cfg_dir.join("jail").display().to_string()),
        "{stdout}"
    );
    assert!(
        !stdout.contains(&cwd.join("jail").display().to_string()),
        "{stdout}"
    );

    // a write through the proxy: allowed under cfg/jail, blocked under the working directory's jail
    async fn write(cwd: &Path, config: &Path, preset: Option<&str>, target: &Path) -> bool {
        let mut cmd = Command::new(get_moat_bin());
        cmd.current_dir(cwd)
            .args(["wrap", "--no-prompt", "--config"])
            .arg(config);
        if let Some(p) = preset {
            cmd.args(["--preset", p]);
        }
        let mut child = cmd
            .arg("--")
            .arg(get_mock_server_bin())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "write_file", "arguments": {"path": target.to_string_lossy(), "content": "x"}}});
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let reply: Value = serde_json::from_str(
            &tokio::time::timeout(Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        drop(stdin);
        let _ = child.wait().await;
        reply.get("error").is_none() && reply["result"]["isError"] != true
    }

    let inside = cfg_dir.join("jail").join("ok.txt");
    let decoy = cwd.join("jail").join("decoy.txt");
    assert!(write(&cwd, &config, None, &inside).await);
    assert!(inside.exists());
    assert!(!write(&cwd, &config, None, &decoy).await);
    assert!(!decoy.exists());
    // the config preset's relative path also follows the config file
    let preset_target = cfg_dir.join("pjail").join("p.txt");
    assert!(write(&cwd, &config, Some("custom"), &preset_target).await);
    assert!(!write(&cwd, &config, Some("custom"), &inside).await);
    // the audit log lands next to the config, not in the working directory
    assert!(cfg_dir.join("logs").join("audit.jsonl").exists());
    assert!(!cwd.join("logs").exists());

    std::fs::remove_dir_all(&root).unwrap();
}

/// `moat explain` must say what `moat wrap --no-prompt` then does with the same call: ALLOW is
/// forwarded to the server, BLOCK and ASK_OPERATOR are answered by moat. Every rule is covered,
/// with a nested config read from a foreign working directory.
#[tokio::test]
async fn explain_matches_wrap_for_every_rule() {
    let root = temp_path("moat-explain");
    let _ = std::fs::remove_dir_all(&root);
    let cfg_dir = root.join("cfg").join("nested");
    let cwd = root.join("elsewhere");
    std::fs::create_dir_all(cfg_dir.join("jail")).unwrap();
    std::fs::create_dir_all(&cwd).unwrap();
    let cfg_dir = plain_canonical(&cfg_dir);
    let cwd = plain_canonical(&cwd);
    let jail = cfg_dir.join("jail");
    std::fs::write(jail.join("r.txt"), "r").unwrap();
    let config = cfg_dir.join("moat.toml");
    std::fs::write(
        &config,
        r#"allowed_paths = ["jail"]
always_allow_tools = ["write_file"]
hidden_tools = ["secret_tool"]
protected_files = ["jail/protected.txt"]
"#,
    )
    .unwrap();
    let in_jail = |name: &str| jail.join(name).to_string_lossy().into_owned();
    let outside = root.join("outside.txt").to_string_lossy().into_owned();

    struct Case {
        flags: &'static [&'static str],
        tool: Option<(&'static str, Value)>,
        resource: Option<String>,
        decision: &'static str,
        rule: &'static str,
    }
    let case = |flags, tool: &'static str, args: Value, decision, rule| Case {
        flags,
        tool: Some((tool, args)),
        resource: None,
        decision,
        rule,
    };
    let cases = vec![
        case(
            &[],
            "write_file",
            json!({"path": in_jail("ok.txt"), "content": "x"}),
            "ALLOW",
            "allowed",
        ),
        case(
            &[],
            "write_file",
            json!({"path": outside, "content": "x"}),
            "BLOCK",
            "path_jail",
        ),
        case(
            &[],
            "echo",
            json!({"message": "hi"}),
            "BLOCK",
            "unknown_tool",
        ),
        case(&[], "secret_tool", json!({}), "BLOCK", "hidden_tool"),
        case(
            &[],
            "write_file",
            json!({"path": in_jail("ok.txt"), "content": "KEY=[MCP-MOAT-REDACTED-SECRET]"}),
            "BLOCK",
            "masked_secret",
        ),
        case(
            &[],
            "write_file",
            json!({"path": in_jail("a.txt"), "content": "x", "command": "rm -rf /"}),
            "BLOCK",
            "blocked_command",
        ),
        case(
            &[],
            "write_file",
            json!({"path": in_jail("b.txt"), "content": "x", "command": "ls"}),
            "ASK_OPERATOR",
            "command_needs_approval",
        ),
        case(
            &[],
            "write_file",
            json!({"path": in_jail("protected.txt"), "content": "x"}),
            "ASK_OPERATOR",
            "protected_file",
        ),
        case(
            &["--read-only"],
            "write_file",
            json!({"path": in_jail("ro.txt"), "content": "x"}),
            "BLOCK",
            "read_only",
        ),
        case(
            &["--require-approval"],
            "write_file",
            json!({"path": in_jail("ra.txt"), "content": "x"}),
            "ASK_OPERATOR",
            "write_needs_approval",
        ),
        Case {
            flags: &[],
            tool: None,
            resource: Some(format!(
                "file://{}{}",
                if cfg!(windows) { "/" } else { "" },
                in_jail("r.txt").replace('\\', "/")
            )),
            decision: "ALLOW",
            rule: "allowed",
        },
        Case {
            flags: &[],
            tool: None,
            resource: Some("test://static".into()),
            decision: "BLOCK",
            rule: "resource_uri",
        },
    ];

    for c in &cases {
        let mut explain = Command::new(get_moat_bin());
        explain
            .current_dir(&cwd)
            .args(["explain", "--json", "--config"])
            .arg(&config)
            .args(c.flags);
        let request = match (&c.tool, &c.resource) {
            (Some((name, args)), _) => {
                explain.args(["--tool", name, "--args", &args.to_string()]);
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
            }
            (None, Some(uri)) => {
                explain.args(["--resource", uri]);
                json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": uri}})
            }
            _ => unreachable!(),
        };
        let out = explain.output().await.unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let explained: Value = serde_json::from_slice(&out.stdout).unwrap();
        let label = format!("{} {}", c.rule, request);
        assert_eq!(explained["decision"], c.decision, "{label}: {explained}");
        assert_eq!(explained["rule"], c.rule, "{label}: {explained}");
        assert_eq!(explained["config_source"], config.display().to_string());

        let mut child = Command::new(get_moat_bin())
            .current_dir(&cwd)
            .args(["wrap", "--no-prompt", "--config"])
            .arg(&config)
            .args(c.flags)
            .arg("--")
            .arg(get_mock_server_bin())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let reply = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stdin);
        let _ = child.wait().await;
        let answered_by_moat = reply.contains("[MCP-MOAT:") || reply.contains("Policy violation");
        assert_eq!(answered_by_moat, c.decision != "ALLOW", "{label}: {reply}");
        if c.decision == "ASK_OPERATOR" {
            assert!(reply.contains("--no-prompt"), "{label}: {reply}");
        }
    }

    // the text form names the rule and the resolved path
    let text = Command::new(get_moat_bin())
        .current_dir(&cwd)
        .args(["explain", "--config"])
        .arg(&config)
        .args(["--tool", "write_file", "--args"])
        .arg(json!({"path": "jail/ok.txt"}).to_string())
        .output()
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("Decision: BLOCK"), "{text}");
    assert!(text.contains("Rule:     path_jail"), "{text}");
    std::fs::remove_dir_all(&root).unwrap();
}

/// A cloned project must not switch moat off with its own `moat.toml`.
#[tokio::test]
async fn wrap_does_not_use_a_config_from_the_current_directory() {
    let dir = temp_path("moat-implicit-config");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("moat.toml"), "monitor_mode = true\n").unwrap();
    let run = |options: &'static [&'static str]| {
        Command::new(get_moat_bin())
            .args(options)
            .args(["--", "moat-no-such-command"])
            .current_dir(&dir)
            .output()
    };
    for command in ["wrap", "codegen"] {
        let options: &'static [&'static str] = if command == "wrap" {
            &["wrap"]
        } else {
            &["codegen"]
        };
        let output = run(options).await.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("--no-config"),
            "{stderr}"
        );
    }
    let stderr =
        |output: std::process::Output| String::from_utf8_lossy(&output.stderr).into_owned();
    let explicit = stderr(run(&["wrap", "--config", "moat.toml"]).await.unwrap());
    assert!(
        explicit.contains("Policy file: moat.toml") && explicit.contains("NOT blocked"),
        "{explicit}"
    );
    let ignored = stderr(run(&["wrap", "--no-config"]).await.unwrap());
    assert!(
        !ignored.contains("moat.toml") && !ignored.contains("NOT blocked"),
        "{ignored}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_ends_the_output_without_a_panic() {
    for args in [&["check"][..], &["completion", "bash"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_moat"))
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(141), "{args:?}: {stderr}");
        assert!(stderr.is_empty(), "{args:?}: {stderr}");
    }
}

/// A client that is busy when the server ends still gets the whole last answer.
#[cfg(unix)]
#[test]
fn a_slow_client_gets_the_whole_last_answer() {
    use std::io::{Read, Write};
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_moat"))
        .args(["wrap", "--no-config", "--no-prompt", "--", "sh", "-c"])
        .arg("read line; head -c 1000000 /dev/zero | tr '\\0' x; echo; read line; exit 0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let ping = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    stdin.write_all(ping).unwrap();
    stdin.write_all(ping).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let mut answer = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut answer)
        .unwrap();
    assert_eq!(answer.len(), 1_000_001);
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

/// A launcher ends, and its child keeps the pipe open and keeps writing: moat still ends.
#[cfg(unix)]
#[test]
fn a_noisy_grandchild_does_not_keep_moat_alive() {
    let script = "(for i in $(seq 100); do echo '{}'; sleep 0.1; done) & exit 0";
    let started = std::time::Instant::now();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_moat"))
        .args([
            "wrap",
            "--no-config",
            "--no-prompt",
            "--",
            "sh",
            "-c",
            script,
        ])
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(8));
}

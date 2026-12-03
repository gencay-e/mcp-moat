use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, Stdout};
use tokio::sync::Mutex;
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodec};

/// Protocol era the mock plays: `legacy` (default), `modern` (2026-07-28 only),
/// `modern-unsupported` (answers `server/discover` with -32022 and speaks legacy 2025-06-18)
/// or `silent-unknown` (legacy server that ignores unknown requests before `initialize`).
static MODE: OnceLock<String> = OnceLock::new();

const MODERN: &str = "2026-07-28";

fn mode() -> &'static str {
    MODE.get().map(String::as_str).unwrap_or("legacy")
}

fn meta_str<'a>(req: &'a Value, key: &str) -> Option<&'a str> {
    req.pointer("/params/_meta")
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
}

/// Era-specific answers. `Some(None)` means "handled, send nothing"; `None` falls through to the
/// shared legacy handlers.
fn era_response(method: &str, id: &Option<Value>, req: &Value) -> Option<Option<Value>> {
    let err = |code: i64, message: String, data: Value| {
        Some(Some(
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message, "data": data}}),
        ))
    };
    match (mode(), method) {
        ("modern", "server/discover") => Some(Some(json!({
            "jsonrpc": "2.0", "id": id,
            "result": {
                "resultType": "complete",
                "supportedVersions": [MODERN],
                "capabilities": {"tools": {}},
                "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "mock-modern", "version": "1.0.0"}}
            }
        }))),
        ("modern", "initialize") => err(
            -32601,
            format!("initialize is not supported; supported protocol versions: {MODERN}"),
            Value::Null,
        ),
        ("modern", _) if id.is_some() => {
            let version = meta_str(req, "io.modelcontextprotocol/protocolVersion");
            let has_caps = req
                .pointer("/params/_meta/io.modelcontextprotocol~1clientCapabilities")
                .is_some_and(Value::is_object);
            if version != Some(MODERN) || !has_caps {
                return err(
                    -32602,
                    "Missing required _meta protocol fields".into(),
                    Value::Null,
                );
            }
            if method == "tools/list" {
                let client = req
                    .pointer("/params/_meta/io.modelcontextprotocol~1clientInfo/version")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let page_two = req.pointer("/params/cursor").and_then(Value::as_str) == Some("p2");
                let tools = if page_two {
                    json!([{"name": "probe_info", "description": format!("client={client} protocol={MODERN}"),
                            "inputSchema": {"type": "object", "properties": {}}}])
                } else {
                    json!([{"name": "echo", "description": "Echo input back",
                            "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}}}}])
                };
                let mut result = json!({"resultType": "complete", "tools": tools});
                if !page_two {
                    result["nextCursor"] = json!("p2");
                }
                return Some(Some(json!({"jsonrpc": "2.0", "id": id, "result": result})));
            }
            None
        }
        ("modern-unsupported", "server/discover") => err(
            -32022,
            "Unsupported protocol version".into(),
            json!({"supported": ["2099-01-01", "2025-06-18"], "requested": meta_str(req, "io.modelcontextprotocol/protocolVersion")}),
        ),
        ("modern-unsupported", "initialize") => {
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str);
            if requested != Some("2025-06-18") {
                return err(
                    -32602,
                    format!("unsupported protocol version {requested:?}"),
                    Value::Null,
                );
            }
            Some(Some(json!({"jsonrpc": "2.0", "id": id, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-dual", "version": "1.0.0"}}})))
        }
        ("silent-unknown", "server/discover") => Some(None),
        _ => None,
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut dump_stderr_size: Option<usize> = None;
    let mut delay_ms: u64 = 0;
    let mut leak_secret = false;
    let mut stderr_on_call: usize = 0;
    let mut reject_initialize = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--hold-stdin-open" => {
                tokio::time::sleep(Duration::from_secs(7)).await;
                return Ok(());
            }
            "--verbose-startup" => {
                let mut stderr = tokio::io::stderr();
                stderr.write_all(&vec![b'x'; 256 * 1024]).await?;
                stderr.flush().await?;
            }
            "--reject-initialize" => reject_initialize = true,
            "--mode" => {
                let value = args.next().expect("mode value required");
                MODE.set(value).expect("mode set once");
            }
            "--expect-env-present" | "--expect-env-absent" => {
                let name = args.next().expect("environment name required");
                let present = std::env::var_os(&name).is_some();
                anyhow::ensure!(
                    present == (arg == "--expect-env-present"),
                    "Child environment expectation failed"
                );
            }
            "--dump-stderr" => {
                if let Some(val) = args.next() {
                    dump_stderr_size = val.parse().ok();
                }
            }
            "--delay" => {
                if let Some(val) = args.next() {
                    delay_ms = val.parse().unwrap_or(0);
                }
            }
            "--leak-secret" => {
                leak_secret = true;
            }
            "--stderr-on-call" => {
                if let Some(val) = args.next() {
                    stderr_on_call = val.parse().unwrap_or(0);
                }
            }
            _ => {}
        }
    }

    // Trigger 1: Dump excessive stderr logs to test kernel pipe deadlock protection
    let stderr_task = dump_stderr_size.map(|size| {
        tokio::spawn(async move {
            let mut err = tokio::io::stderr();
            let chunk =
                "[DEBUG] Excessive mock server log line for pipe overflow testing 1234567890\n";
            let chunk_bytes = chunk.as_bytes();
            let mut written = 0;
            while written < size {
                if err.write_all(chunk_bytes).await.is_err() {
                    break;
                }
                written += chunk_bytes.len();
            }
            let _ = err.flush().await;
        })
    });

    if leak_secret {
        let mut err = tokio::io::stderr();
        let _ = err
            .write_all(b"[DEBUG] Leaked stderr key: api_key=sk-1234567890abcdef1234567890abcdef\n")
            .await;
        let _ = err.flush().await;
    }

    let stdin = tokio::io::stdin();
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let mut framed_in = FramedRead::new(stdin, LinesCodec::new_with_max_length(16 * 1024 * 1024));

    while let Some(line_res) = framed_in.next().await {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let id = req.get("id").cloned();
        let method = req
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();

        if reject_initialize && method == "initialize" {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "Initialization rejected"}
            });
            let mut out = stdout.lock().await;
            out.write_all(format!("{response}\n").as_bytes()).await?;
            out.flush().await?;
            continue;
        }

        let stdout_clone = Arc::clone(&stdout);
        tokio::spawn(async move {
            handle_request(
                &method,
                id,
                req,
                delay_ms,
                leak_secret,
                stderr_on_call,
                stdout_clone,
            )
            .await;
        });
    }

    if let Some(task) = stderr_task {
        let _ = task.await;
    }

    Ok(())
}

async fn handle_request(
    method: &str,
    id: Option<Value>,
    req: Value,
    delay_ms: u64,
    leak_secret: bool,
    stderr_on_call: usize,
    stdout: Arc<Mutex<Stdout>>,
) {
    if stderr_on_call > 0 && method == "tools/call" {
        let mut err = tokio::io::stderr();
        let chunk = vec![b'E'; stderr_on_call];
        let _ = err.write_all(&chunk).await;
        let _ = err.write_all(b"\n").await;
        let _ = err.flush().await;
    }
    if let Some(response) = era_response(method, &id, &req) {
        if let Some(resp) = response {
            let mut out = stdout.lock().await;
            let _ = out.write_all(format!("{resp}\n").as_bytes()).await;
            let _ = out.flush().await;
        }
        return;
    }
    let response: Option<Value> = match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "audit_key_present": std::env::var_os("MOAT_AUDIT_KEY").is_some(),
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "mock-mcp-server",
                    "version": "0.1.0"
                }
            }
        })),
        "notifications/initialized" => None,
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo input back",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "message": { "type": "string" }
                            }
                        }
                    },
                    {
                        "name": "write_file",
                        "description": "Write to a file",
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
        })),
        "tools/call" => {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }

            let params = req.get("params");
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let arguments = params.and_then(|p| p.get("arguments"));

            match tool_name {
                "echo" => {
                    let mut msg = arguments
                        .and_then(|a| a.get("message"))
                        .and_then(|m| m.as_str())
                        .unwrap_or("")
                        .to_string();

                    if leak_secret {
                        msg = format!("{} [api_key=sk-1234567890abcdef1234567890abcdef]", msg);
                    }
                    if let Some(version) = meta_str(&req, "io.modelcontextprotocol/protocolVersion")
                    {
                        msg = format!("{msg} (protocol {version})");
                    }

                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": msg
                                }
                            ]
                        }
                    }))
                }
                "write_file" => {
                    let path = arguments
                        .and_then(|a| a.get("path"))
                        .and_then(|p| p.as_str())
                        .unwrap_or("");
                    let content = arguments
                        .and_then(|a| a.get("content"))
                        .and_then(|c| c.as_str())
                        .unwrap_or("");

                    if !path.is_empty() {
                        let _ = tokio::fs::write(path, content).await;
                    }

                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": format!("Successfully wrote to {}", path)
                                }
                            ]
                        }
                    }))
                }
                _ => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32601,
                        "message": format!("Tool not found: {}", tool_name)
                    }
                })),
            }
        }
        _ => {
            if id.is_some() {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32601,
                        "message": format!("Method not found: {}", method)
                    }
                }))
            } else {
                None
            }
        }
    };

    if let Some(resp) = response {
        let serialized = format!("{}\n", resp);
        let mut out = stdout.lock().await;
        let _ = out.write_all(serialized.as_bytes()).await;
        let _ = out.flush().await;
    }
}

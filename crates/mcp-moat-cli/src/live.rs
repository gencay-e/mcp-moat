//! Live `tools/list` retrieval for `moat codegen`.
//!
//! MCP 2026-07-28 is stateless: every request names its protocol version in `params._meta`.
//! Following the stdio backward-compatibility rules, codegen first probes with `server/discover`:
//! a `DiscoverResult` or an `UnsupportedProtocolVersionError` (-32022) identifies a modern server,
//! any other error or no answer identifies a handshake-based (legacy) server.
use anyhow::{bail, Context, Result};
use mcp_moat_tty::display_safe;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

pub const MODERN_VERSION: &str = "2026-07-28";
/// Handshake-based revisions codegen can speak, newest first.
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_PAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_TOTAL_TOOLS: usize = 4096;
const MAX_CURSOR_BYTES: usize = 4096;
const MAX_ERROR_CHARS: usize = 512;

const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PAGES: usize = 100;
const DISCOVER_ID: i64 = 0;
const INITIALIZE_ID: i64 = 1;
const INITIALIZE_RETRY_ID: i64 = 1000;
const FIRST_LIST_ID: i64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Era {
    Modern,
    Legacy(&'static str),
}

/// What the `server/discover` probe says about the server.
#[derive(Debug, PartialEq, Eq)]
enum Probe {
    /// Modern server that supports 2026-07-28.
    Modern,
    /// Server that advertised versions and the newest legacy one both sides speak.
    Legacy(&'static str),
    /// Not a recognized modern answer: fall back to the `initialize` handshake.
    Fallback,
}

fn client_info() -> Value {
    json!({ "name": "mcp-moat-codegen", "version": env!("CARGO_PKG_VERSION") })
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
        "io.modelcontextprotocol/clientInfo": client_info(),
        "io.modelcontextprotocol/clientCapabilities": {}
    })
}

async fn send(stdin: &mut (impl AsyncWrite + Unpin), message: &Value) -> Result<()> {
    stdin.write_all(format!("{message}\n").as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}

fn safe(text: &str) -> String {
    display_safe(text, false)
}

fn safe_short(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        safe(&format!("{head}..."))
    } else {
        safe(&head)
    }
}

/// Reads a single UTF-8-lossy line bounded by `MAX_LINE_BYTES` (never OOMs on unbounded stdout).
async fn read_bounded_line(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > MAX_LINE_BYTES {
                reader.consume(pos + 1);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Server stdout line exceeded 16 MB limit",
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        }
        let take = available.len();
        if buf.len() + take > MAX_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Server stdout line exceeded 16 MB limit",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(take);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

async fn read_response_sized(
    reader: &mut (impl AsyncBufRead + Unpin),
    ids: &[i64],
) -> std::io::Result<Option<(Value, usize)>> {
    while let Some(line) = read_bounded_line(reader).await? {
        let len = line.len();
        let Ok(response) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = response.get("id").and_then(Value::as_i64);
        if id.is_some_and(|id| ids.contains(&id)) && response.get("method").is_none() {
            return Ok(Some((response, len)));
        }
    }
    Ok(None)
}

/// Reads lines until a response (not a request) with one of `ids` arrives; `None` at EOF.
pub async fn read_response(
    reader: &mut (impl AsyncBufRead + Unpin),
    ids: &[i64],
) -> std::io::Result<Option<Value>> {
    Ok(read_response_sized(reader, ids)
        .await?
        .map(|(resp, _)| resp))
}

fn pick_version(supported: &[&str], cmd: &str) -> Result<Probe> {
    if supported.contains(&MODERN_VERSION) {
        return Ok(Probe::Modern);
    }
    match LEGACY_VERSIONS.iter().find(|v| supported.contains(v)) {
        Some(version) => Ok(Probe::Legacy(version)),
        None => bail!(
            "MCP server '{}' supports protocol versions {:?}; moat codegen supports {} and {:?}",
            safe(cmd),
            supported.iter().map(|s| safe(s)).collect::<Vec<_>>(),
            MODERN_VERSION,
            LEGACY_VERSIONS
        ),
    }
}

fn string_list(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn classify_probe(response: &Value, cmd: &str) -> Result<Probe> {
    if let Some(error) = response.get("error") {
        if error.get("code").and_then(Value::as_i64) == Some(UNSUPPORTED_PROTOCOL_VERSION) {
            let supported = string_list(error.pointer("/data/supported"));
            return pick_version(&supported, cmd);
        }
        return Ok(Probe::Fallback);
    }
    match response.get("result") {
        Some(result) if result.get("supportedVersions").is_some_and(Value::is_array) => {
            check_result_type(result, cmd, "server/discover")?;
            pick_version(&string_list(result.get("supportedVersions")), cmd)
        }
        _ => Ok(Probe::Fallback),
    }
}

/// A missing `resultType` means `complete` (earlier revisions); anything else is not a final list.
fn check_result_type(result: &Value, cmd: &str, method: &str) -> Result<()> {
    match result.get("resultType").and_then(Value::as_str) {
        None | Some("complete") => Ok(()),
        Some(other) => bail!(
            "MCP server '{}' returned unsupported resultType '{}' for {}",
            safe(cmd),
            safe(other),
            method
        ),
    }
}

/// Runs the legacy handshake. With `watch_discover`, a late `server/discover` answer that
/// identifies a modern server still wins (slow-starting modern servers miss the probe timeout).
async fn initialize(
    stdin: &mut (impl AsyncWrite + Unpin),
    reader: &mut (impl AsyncBufRead + Unpin),
    cmd: &str,
    version: &'static str,
    watch_discover: bool,
) -> Result<Era> {
    let mut current_version = version;
    let mut expected_init_id = INITIALIZE_ID;
    let mut hinted_legacy: Option<&'static str> = None;
    let mut watch = watch_discover;
    let handshake = json!({
        "jsonrpc": "2.0",
        "id": expected_init_id,
        "method": "initialize",
        "params": { "protocolVersion": current_version, "capabilities": {}, "clientInfo": client_info() }
    });
    send(stdin, &handshake).await?;
    loop {
        let ids: &[i64] = if watch {
            &[DISCOVER_ID, expected_init_id]
        } else {
            &[expected_init_id]
        };
        let response = read_response(reader, ids).await?.with_context(|| {
            format!(
                "MCP server '{}' exited before returning initialize",
                safe(cmd)
            )
        })?;
        if response.get("id").and_then(Value::as_i64) == Some(DISCOVER_ID) {
            watch = false;
            match classify_probe(&response, cmd)? {
                Probe::Modern => return Ok(Era::Modern),
                Probe::Legacy(negotiated) if negotiated != current_version => {
                    hinted_legacy = Some(negotiated);
                }
                Probe::Legacy(_) | Probe::Fallback => {}
            }
            continue;
        }
        let valid_result = response
            .get("result")
            .filter(|_| response.get("error").is_none())
            .filter(|r| r.is_object());
        let Some(result) = valid_result else {
            if let Some(negotiated) = hinted_legacy.take() {
                current_version = negotiated;
                expected_init_id = INITIALIZE_RETRY_ID;
                let retry = json!({
                    "jsonrpc": "2.0",
                    "id": expected_init_id,
                    "method": "initialize",
                    "params": { "protocolVersion": current_version, "capabilities": {}, "clientInfo": client_info() }
                });
                send(stdin, &retry).await?;
                continue;
            }
            bail!("MCP server '{}' rejected initialization", safe(cmd));
        };
        let negotiated = match result.get("protocolVersion").and_then(Value::as_str) {
            Some(answer) => *LEGACY_VERSIONS
                .iter()
                .find(|v| **v == answer)
                .with_context(|| {
                    format!(
                        "MCP server '{}' negotiated unsupported protocol version '{}'",
                        safe(cmd),
                        safe(answer)
                    )
                })?,
            None => {
                eprintln!(
                    "[moat:codegen] Warning: MCP server '{}' sent no protocolVersion; assuming {}",
                    safe(cmd),
                    current_version
                );
                current_version
            }
        };
        send(
            stdin,
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await?;
        return Ok(Era::Legacy(negotiated));
    }
}

async fn list_tools(
    stdin: &mut (impl AsyncWrite + Unpin),
    reader: &mut (impl AsyncBufRead + Unpin),
    cmd: &str,
    era: Era,
) -> Result<Value> {
    let mut all_tools: Vec<Value> = Vec::new();
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut total_bytes: usize = 0;
    for page in 1..=MAX_PAGES {
        let id = FIRST_LIST_ID + page as i64 - 1;
        let mut params = serde_json::Map::new();
        if era == Era::Modern {
            params.insert("_meta".into(), modern_meta());
        }
        if let Some(c) = &cursor {
            params.insert("cursor".into(), json!(c));
        }
        let mut request = json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list" });
        if !params.is_empty() {
            request["params"] = Value::Object(params);
        }
        send(stdin, &request).await?;

        let (mut response, page_bytes) =
            read_response_sized(reader, &[id]).await?.with_context(|| {
                format!(
                    "MCP server '{}' exited before returning tools/list",
                    safe(cmd)
                )
            })?;
        total_bytes = total_bytes.saturating_add(page_bytes);
        if total_bytes > MAX_TOTAL_PAGE_BYTES {
            bail!(
                "MCP server '{}' exceeded {} bytes across tools/list pages",
                safe(cmd),
                MAX_TOTAL_PAGE_BYTES
            );
        }
        if let Some(err) = response.get("error") {
            bail!(
                "MCP server '{}' returned error on tools/list page {}: {}",
                safe(cmd),
                page,
                safe_short(&err.to_string(), MAX_ERROR_CHARS)
            );
        }
        let result_val = response
            .get_mut("result")
            .filter(|r| r.is_object())
            .with_context(|| {
                format!(
                    "MCP server '{}' returned invalid tools/list result on page {}",
                    safe(cmd),
                    page
                )
            })?;
        check_result_type(result_val, cmd, "tools/list")?;
        let result = result_val.as_object_mut().expect("checked is_object");
        let next_cursor = result
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let page_tools = result
            .get_mut("tools")
            .and_then(Value::as_array_mut)
            .with_context(|| {
                format!(
                    "MCP server '{}' missing 'result.tools' array on page {}",
                    safe(cmd),
                    page
                )
            })?;
        if all_tools.len().saturating_add(page_tools.len()) > MAX_TOTAL_TOOLS {
            bail!(
                "MCP server '{}' exceeded {} total tools across tools/list pages",
                safe(cmd),
                MAX_TOTAL_TOOLS
            );
        }
        all_tools.append(page_tools);

        match next_cursor {
            Some(next) => {
                if next.len() > MAX_CURSOR_BYTES {
                    bail!(
                        "MCP server '{}' returned oversized pagination cursor on page {}",
                        safe(cmd),
                        page
                    );
                }
                if !seen_cursors.insert(next.clone()) {
                    bail!(
                        "MCP server '{}' repeated pagination cursor '{}'",
                        safe(cmd),
                        safe_short(&next, 128)
                    );
                }
                cursor = Some(next);
            }
            None => return Ok(json!({ "tools": all_tools })),
        }
    }
    bail!(
        "MCP server '{}' exceeded {} tools/list pages without finishing",
        safe(cmd),
        MAX_PAGES
    )
}

/// Detects the server's protocol era, then collects every `tools/list` page.
pub async fn fetch_tools(
    stdin: &mut (impl AsyncWrite + Unpin),
    reader: &mut (impl AsyncBufRead + Unpin),
    cmd: &str,
) -> Result<Value> {
    let discover = json!({
        "jsonrpc": "2.0",
        "id": DISCOVER_ID,
        "method": "server/discover",
        "params": { "_meta": modern_meta() }
    });
    send(stdin, &discover).await?;
    let probe =
        match tokio::time::timeout(PROBE_TIMEOUT, read_response(reader, &[DISCOVER_ID])).await {
            Ok(Ok(Some(response))) => Some(classify_probe(&response, cmd)?),
            // EOF: the legacy handshake reports that the server exited
            Ok(Ok(None)) => Some(Probe::Fallback),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => None,
        };
    let era = match probe {
        Some(Probe::Modern) => Era::Modern,
        Some(Probe::Legacy(version)) => initialize(stdin, reader, cmd, version, false).await?,
        Some(Probe::Fallback) => initialize(stdin, reader, cmd, LEGACY_VERSIONS[0], false).await?,
        None => initialize(stdin, reader, cmd, LEGACY_VERSIONS[0], true).await?,
    };
    match era {
        Era::Modern => eprintln!("[moat:codegen] Protocol: {} (stateless)", MODERN_VERSION),
        Era::Legacy(v) => eprintln!("[moat:codegen] Protocol: {} (initialize handshake)", v),
    }
    list_tools(stdin, reader, cmd, era).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_classification_follows_the_stdio_compatibility_rules() {
        let discover =
            |versions: Value| json!({"id": 0, "result": {"supportedVersions": versions}});
        assert_eq!(
            classify_probe(&discover(json!(["2026-07-28"])), "s").unwrap(),
            Probe::Modern
        );
        assert_eq!(
            classify_probe(&discover(json!(["2099-01-01", "2025-03-26"])), "s").unwrap(),
            Probe::Legacy("2025-03-26")
        );
        let unsupported = json!({"id": 0, "error": {"code": -32022, "message": "x",
            "data": {"supported": ["2025-06-18", "2024-11-05"]}}});
        assert_eq!(
            classify_probe(&unsupported, "s").unwrap(),
            Probe::Legacy("2025-06-18")
        );
        // fallback is not keyed to one code: -32601, -32602 and others all mean legacy
        for code in [-32601, -32602, -32603, -32000] {
            let legacy = json!({"id": 0, "error": {"code": code, "message": "x"}});
            assert_eq!(classify_probe(&legacy, "s").unwrap(), Probe::Fallback);
        }
        assert!(classify_probe(&discover(json!(["2099-01-01"])), "s").is_err());
        let pending = json!({"id": 0, "result": {"resultType": "input_required",
            "supportedVersions": ["2026-07-28"]}});
        assert!(classify_probe(&pending, "s").is_err());
    }

    #[tokio::test]
    async fn late_legacy_discover_response_renegotiates_initialize_version() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (mut server_write, client_read) = tokio::io::duplex(4096);
        let mut client_lines = BufReader::new(client_read);

        let server = tokio::spawn(async move {
            let mut srv_lines = BufReader::new(server_read).lines();
            // Client sends initial initialize(2025-11-25) after probe timeout
            let first =
                serde_json::from_str::<Value>(&srv_lines.next_line().await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(first["id"], INITIALIZE_ID);
            assert_eq!(first["params"]["protocolVersion"], "2025-11-25");

            // Late discover answer arrives with -32022 supported: ["2025-06-18"], plus error for old initialize
            send(
                &mut server_write,
                &json!({
                    "jsonrpc": "2.0",
                    "id": DISCOVER_ID,
                    "error": {"code": -32022, "message": "unsupported", "data": {"supported": ["2025-06-18"]}}
                }),
            )
            .await
            .unwrap();
            send(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": INITIALIZE_ID, "error": {"code": -32602, "message": "bad version"}}),
            )
            .await
            .unwrap();

            let retry =
                serde_json::from_str::<Value>(&srv_lines.next_line().await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(retry["id"], INITIALIZE_RETRY_ID);
            assert_eq!(retry["params"]["protocolVersion"], "2025-06-18");
            send(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": INITIALIZE_RETRY_ID, "result": {"protocolVersion": "2025-06-18", "capabilities": {}}}),
            )
            .await
            .unwrap();

            let note =
                serde_json::from_str::<Value>(&srv_lines.next_line().await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(note["method"], "notifications/initialized");
        });

        let era = initialize(
            &mut client_write,
            &mut client_lines,
            "mock-slow-legacy",
            LEGACY_VERSIONS[0],
            true,
        )
        .await
        .unwrap();
        assert_eq!(era, Era::Legacy("2025-06-18"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn late_legacy_discover_does_not_duplicate_successful_initialize() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (mut server_write, client_read) = tokio::io::duplex(4096);
        let mut client_lines = BufReader::new(client_read);

        let server = tokio::spawn(async move {
            let mut srv_lines = BufReader::new(server_read).lines();
            let first =
                serde_json::from_str::<Value>(&srv_lines.next_line().await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(first["id"], INITIALIZE_ID);
            assert_eq!(first["params"]["protocolVersion"], "2025-11-25");

            // Server answers late discover with -32022, then accepts initial id 1 directly
            send(
                &mut server_write,
                &json!({
                    "jsonrpc": "2.0",
                    "id": DISCOVER_ID,
                    "error": {"code": -32022, "message": "unsupported", "data": {"supported": ["2025-06-18"]}}
                }),
            )
            .await
            .unwrap();
            send(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": INITIALIZE_ID, "result": {"protocolVersion": "2025-06-18", "capabilities": {}}}),
            )
            .await
            .unwrap();

            // Must proceed straight to notifications/initialized without sending a second initialize
            let next =
                serde_json::from_str::<Value>(&srv_lines.next_line().await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(next["method"], "notifications/initialized");
        });

        let era = initialize(
            &mut client_write,
            &mut client_lines,
            "mock-spec-legacy",
            LEGACY_VERSIONS[0],
            true,
        )
        .await
        .unwrap();
        assert_eq!(era, Era::Legacy("2025-06-18"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn list_tools_rejects_oversized_cursor_too_many_tools_and_truncates_errors() {
        use tokio::io::BufReader;
        // 1. Oversized nextCursor rejected.
        let (mut cw, sr) = tokio::io::duplex(16 * 1024);
        let (mut sw, cr) = tokio::io::duplex(16 * 1024);
        let mut cr = BufReader::new(cr);
        let srv = tokio::spawn(async move {
            let mut lines = BufReader::new(sr).lines();
            let _ = lines.next_line().await.unwrap().unwrap();
            let cursor = "c".repeat(MAX_CURSOR_BYTES + 1);
            send(
                &mut sw,
                &json!({"jsonrpc":"2.0","id":FIRST_LIST_ID,"result":{"tools":[],"nextCursor":cursor}}),
            )
            .await
            .unwrap();
        });
        let err = list_tools(&mut cw, &mut cr, "mock", Era::Legacy(LEGACY_VERSIONS[0]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cursor"), "{err}");
        srv.await.unwrap();

        // 2. Total tools exceeding MAX_TOTAL_TOOLS rejected.
        let (mut cw, sr) = tokio::io::duplex(512 * 1024);
        let (mut sw, cr) = tokio::io::duplex(512 * 1024);
        let mut cr = BufReader::new(cr);
        let srv = tokio::spawn(async move {
            let mut lines = BufReader::new(sr).lines();
            let _ = lines.next_line().await.unwrap().unwrap();
            let tools: Vec<Value> = (0..=MAX_TOTAL_TOOLS)
                .map(|i| json!({"name": format!("t{i}")}))
                .collect();
            send(
                &mut sw,
                &json!({"jsonrpc":"2.0","id":FIRST_LIST_ID,"result":{"tools":tools}}),
            )
            .await
            .unwrap();
        });
        let err = list_tools(&mut cw, &mut cr, "mock", Era::Legacy(LEGACY_VERSIONS[0]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("total tools"), "{err}");
        srv.await.unwrap();

        // 3. Huge error JSON is truncated.
        let (mut cw, sr) = tokio::io::duplex(16 * 1024);
        let (mut sw, cr) = tokio::io::duplex(16 * 1024);
        let mut cr = BufReader::new(cr);
        let srv = tokio::spawn(async move {
            let mut lines = BufReader::new(sr).lines();
            let _ = lines.next_line().await.unwrap().unwrap();
            send(
                &mut sw,
                &json!({"jsonrpc":"2.0","id":FIRST_LIST_ID,"error":{"code":-32000,"message":"e".repeat(2000)}}),
            )
            .await
            .unwrap();
        });
        let err = list_tools(&mut cw, &mut cr, "mock", Era::Legacy(LEGACY_VERSIONS[0]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.len() < 700 && err.contains("..."),
            "len={}: {err}",
            err.len()
        );
        srv.await.unwrap();
    }
}

//! One line from the client or the server: parsing, policy evaluation and output optimization
//! must never panic, whatever the bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::{JsonRpcRequest, PolicyConfig, PolicyEngine, TokenOptimizer, ToolCallParams};
use std::sync::OnceLock;

fn engine() -> &'static PolicyEngine {
    static ENGINE: OnceLock<PolicyEngine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        PolicyEngine::new(PolicyConfig {
            compact_schemas: true,
            max_output_bytes: Some(64),
            hidden_tools: vec!["secret".into()],
            ..PolicyConfig::default()
        })
        .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(request) = serde_json::from_str::<JsonRpcRequest>(line) {
        if let Some(params) = request.params {
            if let Ok(call) = serde_json::from_value::<ToolCallParams>(params.clone()) {
                let _ = engine().explain_tool_call(&call);
            }
            if let Some(uri) = params.get("uri").and_then(|u| u.as_str()) {
                let _ = engine().explain_resource_read(uri);
            }
        }
    }
    let (out, _) = TokenOptimizer::optimize_line(line, engine());
    // optimizing valid JSON must keep it valid JSON
    if serde_json::from_str::<serde_json::Value>(line).is_ok() {
        serde_json::from_str::<serde_json::Value>(&out).expect("optimizer broke valid JSON");
    }
});

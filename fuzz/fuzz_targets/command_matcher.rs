//! Command arguments against the blocklist, the regex blocklist and the metacharacter check:
//! never a panic, and a call carrying a command is never auto-allowed, even for a tool listed
//! in `always_allow_tools`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::policy::has_dangerous_shell_metacharacters;
use mcp_moat_core::{Decision, PolicyConfig, PolicyEngine, ToolCallParams};
use serde_json::json;
use std::sync::OnceLock;

fn engine() -> &'static PolicyEngine {
    static ENGINE: OnceLock<PolicyEngine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        PolicyEngine::new(PolicyConfig {
            always_allow_tools: vec!["run_command".into()],
            blocked_commands_regex: vec![r"(?i)curl\s+.*\|\s*sh".into()],
            ..PolicyConfig::default()
        })
        .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(cmd) = std::str::from_utf8(data) else {
        return;
    };
    let _ = has_dangerous_shell_metacharacters(cmd);
    for key in ["command", "cmd", "script"] {
        let call = ToolCallParams {
            name: "run_command".into(),
            arguments: Some(json!({ key: cmd })),
        };
        let decision = engine().evaluate_tool_call(&call);
        if engine().extract_command_argument(&call).is_some() {
            assert!(decision != Decision::Allow, "{cmd:?} auto-allowed");
        }
    }
});

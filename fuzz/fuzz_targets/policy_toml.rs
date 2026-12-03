//! `moat.toml` loading: any text either fails to parse or yields a config that builds an engine
//! or reports an error, never a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::{PolicyConfig, PolicyEngine};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(config) = toml::from_str::<PolicyConfig>(text) {
        let _ = PolicyEngine::new(config);
    }
});

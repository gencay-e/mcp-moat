//! Secret masking on arbitrary text and messages: never a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::DlpEngine;
use std::sync::LazyLock;

static DLP: LazyLock<DlpEngine> = LazyLock::new(DlpEngine::new);

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    DLP.sanitize_text(&text);
    DLP.sanitize_line(&text);
});

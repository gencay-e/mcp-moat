//! Audit verification on arbitrary logs, with and without a key: never a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::verify_audit_log_with_options;

fuzz_target!(|data: &[u8]| {
    let _ = verify_audit_log_with_options(data, None, false);
    let _ = verify_audit_log_with_options(data, Some(b"fuzz-key"), true);
});

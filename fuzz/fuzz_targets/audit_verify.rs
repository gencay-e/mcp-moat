//! Audit verification on arbitrary logs, with and without a key: never a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::verify_audit_log_with_options;

fuzz_target!(|data: &[u8]| {
    let _ = verify_audit_log_with_options(data, None, false);
    if data.len() > 8 {
        let (key, log) = data.split_at(8);
        let _ = verify_audit_log_with_options(log, Some(key), true);
    }
});

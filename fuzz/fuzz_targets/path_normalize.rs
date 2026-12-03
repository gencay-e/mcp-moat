//! Lexical path checks and `file://` parsing: never a panic, and whatever passes the jail
//! resolves inside it.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mcp_moat_core::{parse_file_uri_to_path, validate_lexical_syntax, PolicyConfig, PolicyEngine};
use std::path::PathBuf;
use std::sync::OnceLock;

fn jail() -> &'static (PathBuf, PolicyEngine) {
    static JAIL: OnceLock<(PathBuf, PolicyEngine)> = OnceLock::new();
    JAIL.get_or_init(|| {
        let root = std::env::temp_dir().join("moat-fuzz-jail");
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let engine = PolicyEngine::new(PolicyConfig {
            allowed_paths: vec![root.clone()],
            ..PolicyConfig::default()
        })
        .unwrap();
        (root, engine)
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let (root, engine) = jail();
    let _ = validate_lexical_syntax(input);
    let _ = parse_file_uri_to_path(input);
    for candidate in [input.to_string(), format!("{}/{input}", root.display())] {
        if let Ok(resolved) = engine.validate_path_secure(&candidate) {
            assert!(resolved.starts_with(root), "{candidate:?} -> {resolved:?}");
        }
    }
});

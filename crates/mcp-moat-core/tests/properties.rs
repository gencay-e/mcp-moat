//! Property tests for three invariants: the path jail never resolves outside its root, output
//! truncation keeps valid UTF-8 and reports the exact number of dropped bytes, and
//! `--compact-schemas` never changes which arguments a schema accepts.
use mcp_moat_core::token::truncate_utf8_safe;
use mcp_moat_core::{
    parse_file_uri_to_path, Decision, PolicyConfig, PolicyEngine, TokenOptimizer, ToolCallParams,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Case count, lowered with `MOAT_PROPTEST_CASES` for quick runs such as mutation testing.
fn cases(default: u32) -> u32 {
    std::env::var("MOAT_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ------------------------------------------------------------------------------- path jail

struct Jail {
    root: PathBuf,
    engine: PolicyEngine,
}

/// root/jail (allowed, with a sub folder) next to root/outside and root/jail-evil, which share
/// the jail's name prefix.
fn jail() -> &'static Jail {
    static JAIL: OnceLock<Jail> = OnceLock::new();
    JAIL.get_or_init(|| {
        let base = std::env::temp_dir().join(format!("moat-prop-jail-{}", std::process::id()));
        for dir in ["jail/sub", "outside", "jail-evil"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        std::fs::write(base.join("outside/secret.txt"), "s").unwrap();
        let canonical = base.join("jail").canonicalize().unwrap();
        let root = PathBuf::from(canonical.to_string_lossy().trim_start_matches(r"\\?\"));
        let engine = PolicyEngine::new(PolicyConfig {
            allowed_paths: vec![root.clone()],
            ..PolicyConfig::default()
        })
        .unwrap();
        Jail { root, engine }
    })
}

/// Path pieces an attacker would combine: traversal, both separators, encodings, null bytes,
/// look-alike Unicode and names that only share a prefix with the jail.
fn path_piece() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "..",
        ".",
        "/",
        "\\",
        "//",
        "sub",
        "outside",
        "secret.txt",
        "jail",
        "jail-evil",
        "a",
        "%2e%2e",
        "%2f",
        "%5c",
        "%252e%252e",
        "%2e%2e%2f",
        "..%2f",
        "..%5c",
        "%00",
        "\0",
        "~",
        "\u{2215}",
        "\u{FF0E}\u{FF0E}",
        "\u{2024}\u{2024}",
        "\u{202E}",
        "\u{00FC}",
        "C:",
        ":",
        "file:",
        "file://",
        "?",
        "#",
        "*",
        " ",
        "...",
        ".\u{0301}.",
    ])
    .prop_map(str::to_string)
}

fn assert_inside(resolved: &Path, input: &str) {
    let root = &jail().root;
    let normalized = PathBuf::from(resolved.to_string_lossy().trim_start_matches(r"\\?\"));
    assert!(
        normalized.starts_with(root),
        "{input:?} resolved to {} outside {}",
        resolved.display(),
        root.display()
    );
    // the resolved path must not climb back out through `..`
    assert!(
        !resolved
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir)),
        "{input:?} resolved to {} with a parent component",
        resolved.display()
    );
    // where it exists, the real location must be inside too
    if let Ok(real) = resolved.canonicalize() {
        let real = PathBuf::from(real.to_string_lossy().trim_start_matches(r"\\?\"));
        assert!(
            real.starts_with(root),
            "{input:?} really is {}",
            real.display()
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(2000)))]

    /// Whatever the pieces, a path that passes `validate_path_secure` lies inside the root.
    #[test]
    fn jail_never_resolves_outside(pieces in prop::collection::vec(path_piece(), 1..8), absolute in any::<bool>()) {
        let tail: String = pieces.concat();
        let candidate = if absolute {
            format!("{}{}{}", jail().root.display(), std::path::MAIN_SEPARATOR, tail)
        } else {
            tail
        };
        if let Ok(resolved) = jail().engine.validate_path_secure(&candidate) {
            assert_inside(&resolved, &candidate);
        }
    }

    /// The same holds for `file://` URIs of `resources/read` and for file tool calls.
    #[test]
    fn jail_holds_for_uris_and_tool_calls(pieces in prop::collection::vec(path_piece(), 1..8)) {
        let root_uri = jail().root.to_string_lossy().replace('\\', "/");
        let slash = if cfg!(windows) { "/" } else { "" };
        let uri = format!("file://{slash}{root_uri}/{}", pieces.concat());
        if let Decision::Allow = jail().engine.evaluate_resource_read(&uri) {
            let path = parse_file_uri_to_path(&uri).unwrap();
            let resolved = jail().engine.validate_path_secure(&path.to_string_lossy()).unwrap();
            assert_inside(&resolved, &uri);
        }
        let path = format!("{}/{}", jail().root.display(), pieces.concat());
        let call = ToolCallParams {
            name: "read_file".into(),
            arguments: Some(json!({ "path": path })),
        };
        let explanation = jail().engine.explain_tool_call(&call);
        if explanation.decision == Decision::Allow {
            for checked in &explanation.checked_paths {
                assert_inside(checked.resolved.as_ref().unwrap(), &path);
            }
        }
    }
}

#[test]
fn jail_fixture_rejects_known_escapes() {
    // guards the property tests against a fixture that accepts everything
    let root = jail().root.display().to_string();
    for escape in [
        format!("{root}/../outside/secret.txt"),
        format!("{root}-evil"),
        format!("{root}/..%2foutside"),
        "../outside".to_string(),
    ] {
        assert!(
            jail().engine.validate_path_secure(&escape).is_err(),
            "{escape} passed"
        );
    }
    assert!(jail()
        .engine
        .validate_path_secure(&format!("{root}/sub"))
        .is_ok());
}

// ------------------------------------------------------------------------- UTF-8 truncation

fn unicode_text() -> impl Strategy<Value = String> {
    let pieces = prop::sample::select(vec![
        "a",
        "Z",
        " ",
        "\u{e4}",
        "\u{df}",
        "\u{20AC}",
        "\u{1F525}",
        "\u{1F600}",
        "e\u{0301}",
        "\u{0301}",
        "\u{200D}",
        "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
        "\u{FEFF}",
        "\n",
        "\u{10FFFF}",
        "\u{7FF}",
        "\u{800}",
    ]);
    prop::collection::vec(pieces, 0..40).prop_map(|p| p.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(3000)))]

    #[test]
    fn truncation_is_the_longest_utf8_prefix_within_budget(text in unicode_text(), budget in 0usize..120) {
        let prefix = truncate_utf8_safe(&text, budget);
        prop_assert!(text.starts_with(prefix));
        prop_assert!(prefix.len() <= budget);
        if prefix.len() < text.len() {
            // the next character would not have fit
            let next = text[prefix.len()..].chars().next().unwrap();
            prop_assert!(prefix.len() + next.len_utf8() > budget);
        }
    }

    /// Through the proxy's output budget: valid UTF-8, the kept prefix fits the budget, and the
    /// reported number of truncated bytes is exact.
    #[test]
    fn output_budget_reports_exact_dropped_bytes(text in unicode_text(), budget in 1usize..80) {
        let policy = PolicyEngine::new(PolicyConfig {
            max_output_bytes: Some(budget),
            ..PolicyConfig::default()
        })
        .unwrap();
        let line = json!({"jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": text}]}}).to_string();
        let (out, stats) = TokenOptimizer::optimize_line(&line, &policy);
        let parsed: Value = serde_json::from_str(&out).unwrap();
        let got = parsed["result"]["content"][0]["text"].as_str().unwrap();
        if text.len() <= budget {
            prop_assert_eq!(got, text.as_str());
            prop_assert_eq!(stats.outputs_truncated, 0);
        } else {
            let marker = "\n...[MCP-MOAT TOKEN GUARD: truncated ";
            let cut = got.find(marker).expect("truncation marker");
            let kept = &got[..cut];
            prop_assert!(kept.len() <= budget);
            prop_assert!(text.starts_with(kept));
            let reported: usize = got[cut + marker.len()..]
                .split(' ')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            prop_assert_eq!(reported, text.len() - kept.len());
            prop_assert_eq!(stats.outputs_truncated, 1);
        }
    }
}

// ------------------------------------------------------------------ --compact-schemas semantics

fn compact(schema: &Value) -> Value {
    let policy = PolicyEngine::new(PolicyConfig {
        compact_schemas: true,
        always_allow_tools: vec!["t".into()],
        ..PolicyConfig::default()
    })
    .unwrap();
    let line = json!({"jsonrpc": "2.0", "id": 1,
        "result": {"tools": [{"name": "t", "description": "d", "inputSchema": schema}]}})
    .to_string();
    let (out, _) = TokenOptimizer::optimize_line(&line, &policy);
    serde_json::from_str::<Value>(&out).unwrap()["result"]["tools"][0]["inputSchema"].clone()
}

const NAMES: [&str; 4] = ["path", "mode", "count", "tags"];

/// One property schema, with annotations compaction may drop and keywords it must keep.
fn leaf_schema() -> impl Strategy<Value = Value> {
    let annotated = |mut v: Value, title: bool, default: bool, long: bool| {
        if title {
            v["title"] = json!("Title");
            v["examples"] = json!(["x"]);
            v["$comment"] = json!("note");
        }
        if default {
            v["default"] = json!(null);
        }
        v["description"] = json!(if long {
            "word ".repeat(80)
        } else {
            "short".into()
        });
        v
    };
    let base = prop_oneof![
        Just(json!({"type": "string", "minLength": 2, "pattern": "^[a-z/]*$"})),
        Just(json!({"type": "integer", "minimum": 0, "maximum": 5})),
        Just(json!({"type": "number", "exclusiveMaximum": 1.5})),
        Just(json!({"type": "boolean"})),
        Just(json!({"enum": ["auto", 4, null]})),
        Just(json!({"type": ["string", "null"]})),
        Just(json!({"type": "array", "items": {"type": "string", "title": "Item"}, "maxItems": 2})),
        Just(json!({"$ref": "#/$defs/region"})),
        Just(json!({"anyOf": [{"type": "integer"}, {"type": "string", "title": "S"}]})),
        Just(json!({"type": "object", "additionalProperties": {"type": "integer", "title": "N"}})),
    ];
    (base, any::<bool>(), any::<bool>(), any::<bool>())
        .prop_map(move |(v, t, d, l)| annotated(v, t, d, l))
}

fn object_schema() -> impl Strategy<Value = Value> {
    (
        prop::collection::vec(leaf_schema(), 4),
        prop::collection::vec(any::<bool>(), 4),
        any::<bool>(),
        prop::sample::select(vec![
            Value::Null,
            json!("https://json-schema.org/draft/2020-12/schema"),
            json!("http://json-schema.org/draft-07/schema#"),
        ]),
    )
        .prop_map(|(leaves, required, closed, dialect)| {
            let mut schema = json!({
                "type": "object",
                "title": "Args",
                "properties": {},
                "required": NAMES.iter().zip(&required).filter(|(_, r)| **r).map(|(n, _)| *n).collect::<Vec<_>>(),
                "$defs": {"region": {"type": "string", "enum": ["eu", "us"], "title": "Region"}},
            });
            for (name, leaf) in NAMES.iter().zip(leaves) {
                schema["properties"][*name] = leaf;
            }
            if closed {
                schema["additionalProperties"] = json!(false);
            }
            if !dialect.is_null() {
                schema["$schema"] = dialect;
                if schema["$schema"].as_str().unwrap().contains("draft-07") {
                    // Draft-07 keeps definitions under `definitions`
                    let defs = schema.as_object_mut().unwrap().remove("$defs").unwrap();
                    schema["definitions"] = defs;
                    for name in NAMES {
                        if schema["properties"][name]["$ref"] == "#/$defs/region" {
                            schema["properties"][name]["$ref"] = json!("#/definitions/region");
                        }
                    }
                }
            }
            schema
        })
}

fn instance_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        (-2i64..8).prop_map(Value::from),
        Just(json!(1.25)),
        Just(json!(2.5)),
        prop::sample::select(vec!["", "a", "ab", "AB", "a/b", "auto", "eu", "us"])
            .prop_map(Value::from),
        Just(json!(["a", "b"])),
        Just(json!(["a", "b", "c"])),
        Just(json!({"n": 1})),
        Just(json!({"n": "x"})),
    ]
}

fn instance() -> impl Strategy<Value = Value> {
    prop::collection::btree_map(
        prop::sample::select(vec!["path", "mode", "count", "tags", "extra"]),
        instance_value(),
        0..5,
    )
    .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}

/// (instance location, failing keyword location) of every validation error.
fn failures(validator: &jsonschema::Validator, value: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = validator
        .iter_errors(value)
        .map(|e| (e.instance_path().to_string(), e.schema_path().to_string()))
        .collect();
    out.sort();
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(1500)))]

    #[test]
    fn compaction_keeps_validation_results(schema in object_schema(), instances in prop::collection::vec(instance(), 1..12)) {
        let compacted = compact(&schema);
        prop_assert_ne!(&compacted, &Value::Null);
        let original = jsonschema::validator_for(&schema).unwrap();
        let slim = jsonschema::validator_for(&compacted)
            .unwrap_or_else(|e| panic!("compacted schema invalid: {e}\n{compacted}"));
        for value in &instances {
            // compare where and why validation fails, not only the overall verdict: random
            // instances are mostly invalid, and a lost keyword would hide behind other errors
            prop_assert_eq!(
                failures(&original, value),
                failures(&slim, value),
                "schema {} compacted to {} disagrees on {}",
                schema,
                compacted,
                value
            );
        }
    }
}

#[test]
fn compaction_fixture_really_compacts() {
    // guards the property test against a no-op compaction
    let schema = json!({"type": "object", "title": "T", "properties": {
        "a": {"type": "string", "title": "A", "examples": ["x"], "description": "word ".repeat(80)}}});
    let compacted = compact(&schema);
    assert!(compacted.get("title").is_none());
    assert!(compacted["properties"]["a"].get("examples").is_none());
    assert!(compacted.to_string().len() < schema.to_string().len());
}

// -------------------------------------------------------------------------------- no panics

/// Pieces that the scanners look for, next to characters of one to four bytes.
fn text_piece() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "password",
            "=",
            ": ",
            "token",
            "_",
            "API_KEY",
            "\"",
            "'",
            "\\",
            "\\n",
            "://",
            "@",
            "[",
            "]",
            "(",
            ")",
            ".",
            "/",
            "~1",
            "%",
            "%2e",
            "-",
            "--",
            " ",
            "\n",
            "\r",
            "git",
            "rm -rf",
            "sudo",
            "file://",
            "-----BEGIN PRIVATE KEY-----",
            "ü",
            "ß",
            "密",
            "🔑",
            "\u{202e}",
            "\u{0}",
            "a",
            "hunter2hunter2",
            "page_token",
            "process.env.",
        ])
        .prop_map(str::to_string),
        any::<char>().prop_map(String::from),
    ]
}

/// Built once: compiling the patterns takes longer than the checks.
fn checks() -> &'static (mcp_moat_core::DlpEngine, PolicyEngine) {
    static CHECKS: OnceLock<(mcp_moat_core::DlpEngine, PolicyEngine)> = OnceLock::new();
    CHECKS.get_or_init(|| {
        let small = PolicyConfig {
            max_output_bytes: Some(20),
            ..PolicyConfig::default()
        };
        (
            mcp_moat_core::DlpEngine::new(),
            PolicyEngine::new(small).unwrap(),
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(1000)))]

    /// A file, a tool call or a server answer must never end the proxy.
    #[test]
    fn no_text_makes_a_check_panic(pieces in prop::collection::vec(text_piece(), 0..14)) {
        let text = pieces.concat();
        let (dlp, small) = checks();
        dlp.sanitize_text(&text);
        dlp.sanitize_line(&text);
        dlp.sanitize_line(&json!({"result": {"content": [{"type": "text", "text": text}]}}).to_string());
        let engine = &jail().engine;
        let _ = parse_file_uri_to_path(&text);
        engine.evaluate_resource_read(&text);
        for (tool, key) in [
            ("read_file", "path"), ("write_file", "content"), ("git_add", "files"),
            ("execute_command", "command"), ("browser_navigate", "url"), ("read_query", "query"),
            ("other", "x"),
        ] {
            engine.explain_tool_call(&ToolCallParams {
                name: tool.to_string(),
                arguments: Some(json!({ key: text, "path": "a.txt" })),
            });
        }
        let line = json!({"result": {"content": [{"type": "text", "text": text}], "structuredContent": {"a": [text]}}});
        TokenOptimizer::optimize_line(
            &line.to_string(),
            small,
        );
    }
}

//! Tests for behavior that `cargo mutants` showed to be unchecked: every assertion here failed for
//! at least one surviving mutant. Expected values are written out by hand.
use mcp_moat_core::codegen::{render, CodegenFormat};
use mcp_moat_core::{
    AuditChain, AuditDecision, AuditDirection, AuditLevel, PolicyConfig, PolicyEngine,
};
use serde_json::{json, Value};

// --------------------------------------------------------------------------------- audit

#[test]
fn audit_level_parses_names_aliases_and_case() {
    for (text, level) in [
        ("full", AuditLevel::Full),
        ("FULL", AuditLevel::Full),
        ("decisions_only", AuditLevel::DecisionsOnly),
        ("decisions", AuditLevel::DecisionsOnly),
        ("violations_only", AuditLevel::ViolationsOnly),
        ("Violations", AuditLevel::ViolationsOnly),
    ] {
        assert_eq!(text.parse::<AuditLevel>(), Ok(level), "{text}");
    }
    let err = "everything".parse::<AuditLevel>().unwrap_err();
    assert!(err.contains("'everything'"), "{err}");
}

#[test]
fn only_a_block_is_a_violation() {
    assert!(AuditDecision::Block { reason: "r".into() }.is_violation());
    assert!(!AuditDecision::Allow.is_violation());
    assert!(!AuditDecision::AskOperator {
        summary: "s".into()
    }
    .is_violation());
}

#[test]
fn verify_hash_rejects_a_changed_event() {
    let mut chain = AuditChain::new("session");
    let event = chain.create_event(
        "1Z".into(),
        AuditDirection::Inbound,
        "tools/call".into(),
        Some("read_file".into()),
        None,
        Some(AuditDecision::Allow),
        None,
        None,
        None,
    );
    assert!(event.verify_hash());
    let mut changed = event.clone();
    changed.tool_name = Some("write_file".into());
    assert!(!changed.verify_hash());
    let mut changed = event;
    changed.decision = Some(AuditDecision::Block { reason: "x".into() });
    assert!(!changed.verify_hash());
}

// ------------------------------------------------------------------------------- codegen

fn engine() -> PolicyEngine {
    PolicyEngine::new(PolicyConfig::default()).unwrap()
}

fn tools() -> Value {
    json!({"tools": [
        {"name": "types", "inputSchema": {"type": "object", "properties": {
            "s": {"type": "string"}, "i": {"type": "integer"}, "n": {"type": "number"},
            "b": {"type": "boolean"}, "z": {"type": "null"}, "o": {"type": "object"},
            "a": {"type": "array", "items": {"type": "integer"}},
            "u": {"type": ["integer", "string"]},
            "nn": {"type": "string", "nullable": true}, "ns": {"type": ["boolean", "null"]},
            "e": {"enum": [true, 1.5, 2, "x", null]}, "eb": {"enum": [false, 7]}},
            "required": ["s", "i", "n", "b", "z", "o", "a", "u", "nn", "ns", "e", "eb"]}},
        {"name": "2fa", "inputSchema": {"type": "object", "properties": {
            "$ok": {"type": "string"}, "_x": {"type": "string"}, "a$b": {"type": "string"},
            "9x": {"type": "string"}, "a-b": {"type": "string"}}}},
        {"name": "a-b", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "a_b", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "a b", "inputSchema": {"type": "object", "properties": {}}}
    ]})
}

fn rendered(format: CodegenFormat) -> String {
    render(&tools(), &engine(), format).unwrap().output
}

#[test]
fn typescript_maps_every_json_type() {
    let ts = rendered(CodegenFormat::TypeScript);
    assert!(
        ts.contains(
            "function types(args: { a: number[]; b: boolean; e: true | 1.5 | 2 | \"x\" | null; \
         eb: false | 7; i: number; n: number; nn: string | null; ns: boolean | null; \
         o: Record<string, unknown>; s: string; u: number | string; z: null }): Promise<unknown>;"
        ),
        "{ts}"
    );
}

#[test]
fn python_maps_every_json_type() {
    let py = rendered(CodegenFormat::Python);
    assert!(
        py.contains(
            "async def types(a: list[int], b: bool, e: bool | float | int | str | None, \
         eb: Literal[False, 7], i: int, n: float, nn: str | None, ns: bool | None, \
         o: dict[str, Any], s: str, u: int | str, z: None) -> Any:"
        ),
        "{py}"
    );
}

#[test]
fn identifiers_are_escaped_per_language() {
    let ts = rendered(CodegenFormat::TypeScript);
    // `$`, `_` and inner `$` are bare TypeScript keys, a leading digit and `-` are quoted
    assert!(ts.contains(
        "function _2fa(args: { $ok?: string; \"9x\"?: string; _x?: string; a$b?: string; \"a-b\"?: string }): Promise<unknown>;"
    ), "{ts}");
    let py = rendered(CodegenFormat::Python);
    assert!(py.contains(
        "async def _2fa(_ok: str = ..., _9x: str = ..., _x: str = ..., a_b: str = ..., a_b_2: str = ...) -> Any:"
    ), "{py}");
}

#[test]
fn three_colliding_tool_names_stay_distinct() {
    let ts = rendered(CodegenFormat::TypeScript);
    // the exact name keeps the bare identifier, the others follow in raw-name order
    assert!(
        ts.contains("/** MCP tool: a-b */\n  function a_b_3(): Promise<unknown>;"),
        "{ts}"
    );
    assert!(ts.contains("function a_b(): Promise<unknown>;"), "{ts}");
    assert!(
        ts.contains("/** MCP tool: a b */\n  function a_b_2(): Promise<unknown>;"),
        "{ts}"
    );
}

#[test]
fn report_numbers_follow_the_sizes() {
    let report = render(&tools(), &engine(), CodegenFormat::TypeScript).unwrap();
    let raw = serde_json::to_string(&tools()["tools"]).unwrap().len();
    assert_eq!(report.raw_bytes, raw);
    assert_eq!(report.compiled_bytes, report.output.len());
    assert_eq!(report.raw_estimated_tokens, raw.div_ceil(4));
    assert_eq!(
        report.compiled_estimated_tokens,
        report.output.len().div_ceil(4)
    );
    let expected = (raw - report.compiled_bytes) as f64 / raw as f64 * 100.0;
    assert!(report.compiled_bytes < raw);
    assert!((report.savings_percent - expected).abs() < 1e-9);

    // output larger than the input: no negative savings
    let tiny = json!({"tools": [{"name": "t"}]});
    let report = render(&tiny, &engine(), CodegenFormat::TypeScript).unwrap();
    assert!(report.compiled_bytes > report.raw_bytes);
    assert_eq!(report.savings_percent, 0.0);
}

// ---------------------------------------------------------------------------------- paths

fn jail(name: &str) -> (std::path::PathBuf, PolicyEngine) {
    let root = std::env::temp_dir().join(format!("moat-gaps-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let canonical = root.canonicalize().unwrap();
    let root = std::path::PathBuf::from(canonical.to_string_lossy().trim_start_matches(r"\\?\"));
    let engine = PolicyEngine::new(PolicyConfig {
        allowed_paths: vec![root.clone()],
        audit_log: Some(root.join("logs").join("audit.jsonl")),
        ..PolicyConfig::default()
    })
    .unwrap();
    (root, engine)
}

#[test]
fn hardlinked_files_are_rejected() {
    let (root, engine) = jail("hardlink");
    let original = root.join("original.txt");
    std::fs::write(&original, "x").unwrap();
    let single = engine.validate_path_secure(&original.to_string_lossy());
    assert!(single.is_ok(), "{single:?}");
    std::fs::hard_link(&original, root.join("alias.txt")).unwrap();
    for path in [root.join("original.txt"), root.join("alias.txt")] {
        let err = engine
            .validate_path_secure(&path.to_string_lossy())
            .unwrap_err();
        assert!(err.to_string().contains("Hardlink alias"), "{err}");
    }
}

#[test]
fn lexical_checks_catch_every_traversal_spelling() {
    use mcp_moat_core::validate_lexical_syntax;
    for bad in [
        "..",
        "../x",
        r"..\x",
        "a/..",
        r"a\..",
        "a/../b",
        r"a\..\b",
        r"a/..\b",
        r"a\../b",
        "PROGRA~1",
        "ABCDEF~12.TOM",
        "a/RUNNER~1/b",
    ] {
        assert!(validate_lexical_syntax(bad).is_err(), "{bad} passed");
    }
    // not short names: stem too long, no digits, extension too long or with a dot
    for ok in ["ABCDEFG~1", "ab~x", "ab~1.toml", "ab~1.b.c", "notes.txt"] {
        assert!(validate_lexical_syntax(ok).is_ok(), "{ok} rejected");
    }
    // cut-off escapes at the end are kept as text, not decoded past the end
    for text in ["a%", "a%2", "%2", "a%2e%2"] {
        let _ = validate_lexical_syntax(text);
    }
    assert!(validate_lexical_syntax("a/%2e%2e/b").is_err());
}

#[test]
fn the_audit_log_and_the_root_are_protected_targets() {
    let (root, engine) = jail("protected");
    std::fs::create_dir_all(root.join("logs")).unwrap();
    std::fs::write(root.join("logs/audit.jsonl"), "").unwrap();
    assert!(engine.is_protected_target(&root));
    assert!(engine.is_protected_target(&root.join("logs/audit.jsonl")));
    // a not yet existing log is matched by its text
    let (root2, engine2) = jail("protected-text");
    assert!(engine2.is_protected_target(&root2.join("logs").join("audit.jsonl")));
    assert!(!engine2.is_protected_target(&root2.join("logs").join("other.jsonl")));
    assert!(!engine.is_protected_target(&root.join("notes.txt")));
}

#[test]
fn uncreated_audit_log_with_curdir_segment_requires_approval() {
    use mcp_moat_core::{Decision, ToolCallParams};
    let root = std::env::temp_dir().join(format!("moat-gaps-curdir-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let canonical = root.canonicalize().unwrap();
    let clean_root =
        std::path::PathBuf::from(canonical.to_string_lossy().trim_start_matches(r"\\?\"));
    let engine = PolicyEngine::new(PolicyConfig {
        allowed_paths: vec![clean_root.clone()],
        always_allow_tools: vec!["write_file".into()],
        audit_log: Some(clean_root.join(".").join("logs").join("audit.jsonl")),
        ..PolicyConfig::default()
    })
    .unwrap();
    // Neither `logs/` nor `audit.jsonl` exist yet; writing to it must still require approval.
    let target = clean_root.join("logs").join("audit.jsonl");
    let explanation = engine.explain_tool_call(&ToolCallParams {
        name: "write_file".into(),
        arguments: Some(json!({ "path": target.to_string_lossy(), "content": "x" })),
    });
    assert!(
        matches!(explanation.decision, Decision::AskOperator { .. }),
        "{explanation:?}"
    );
    assert_eq!(explanation.rule, "protected_file");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn uncreated_audit_log_with_windows_trailing_dots_or_spaces_requires_approval() {
    use mcp_moat_core::{Decision, ToolCallParams};
    let root = std::env::temp_dir().join(format!("moat-gaps-win-dots-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let canonical = root.canonicalize().unwrap();
    let clean_root =
        std::path::PathBuf::from(canonical.to_string_lossy().trim_start_matches(r"\\?\"));
    let engine = PolicyEngine::new(PolicyConfig {
        allowed_paths: vec![clean_root.clone()],
        always_allow_tools: vec!["write_file".into()],
        audit_log: Some(clean_root.join("logs").join("audit.jsonl")),
        ..PolicyConfig::default()
    })
    .unwrap();
    for alias in ["audit.jsonl.", "audit.jsonl ", "AUDIT.JSONL.. "] {
        let target = clean_root.join("logs").join(alias);
        let explanation = engine.explain_tool_call(&ToolCallParams {
            name: "write_file".into(),
            arguments: Some(json!({ "path": target.to_string_lossy(), "content": "x" })),
        });
        assert!(
            matches!(explanation.decision, Decision::AskOperator { .. }),
            "alias {alias:?}: {explanation:?}"
        );
        assert_eq!(explanation.rule, "protected_file");
    }
    let _ = std::fs::remove_dir_all(&root);
}

// -------------------------------------------------------------------------- config and calls

#[test]
fn an_empty_config_file_gets_the_documented_defaults() {
    let config: PolicyConfig = toml::from_str("").unwrap();
    assert!(config.scrub_env);
    assert_eq!(config.allowed_paths, vec![std::path::PathBuf::from(".")]);
    assert_eq!(
        config.always_allow_tools,
        ["list_directory", "read_file", "search_files", "grep"]
    );
}

#[test]
fn path_arguments_are_found_by_key_name() {
    use mcp_moat_core::policy::extract_all_path_arguments;
    use mcp_moat_core::ToolCallParams;
    let keys = [
        "repo_path",
        "src_paths",
        "out_dir",
        "target_directory",
        "x_folder",
        "x_directories",
        "x_folders",
        "x_file",
        "x_files",
        "filename",
        "pathspec",
    ];
    for key in keys {
        let call = ToolCallParams {
            name: "tool".into(),
            arguments: Some(json!({ "nested": [{ key: "/data/x" }] })),
        };
        assert_eq!(extract_all_path_arguments(&call, &[]), ["/data/x"], "{key}");
    }
    let call = ToolCallParams {
        name: "tool".into(),
        arguments: Some(json!({"name": "/data/x", "count": 3})),
    };
    assert!(extract_all_path_arguments(&call, &[]).is_empty());
}

#[test]
fn commands_inside_arrays_are_found_and_summarized() {
    use mcp_moat_core::{Decision, ToolCallParams};
    let engine = engine();
    let call = ToolCallParams {
        name: "run_steps".into(),
        arguments: Some(json!({"steps": [{"command": "make test"}]})),
    };
    assert_eq!(
        engine.extract_command_argument(&call).as_deref(),
        Some("make test")
    );
    match engine.evaluate_tool_call(&call) {
        Decision::AskOperator { action_summary, .. } => assert_eq!(
            action_summary,
            r#"run_steps({"steps":[{"command":"make test"}]})"#
        ),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------- token

fn compact(schema: Value, description: &str) -> Value {
    use mcp_moat_core::TokenOptimizer;
    let policy = PolicyEngine::new(PolicyConfig {
        compact_schemas: true,
        always_allow_tools: vec!["t".into()],
        ..PolicyConfig::default()
    })
    .unwrap();
    let line = json!({"jsonrpc": "2.0", "id": 1,
        "result": {"tools": [{"name": "t", "description": description, "inputSchema": schema}]}})
    .to_string();
    let (out, stats) = TokenOptimizer::optimize_line(&line, &policy);
    assert!(stats.modified());
    assert_eq!(stats.optimized_bytes, out.len());
    serde_json::from_str::<Value>(&out).unwrap()["result"]["tools"][0].clone()
}

#[test]
fn compaction_keeps_the_first_sentence_of_a_description() {
    let tool = compact(
        json!({"type": "object"}),
        "Reads   a file.  Then does\nmore things.",
    );
    assert_eq!(tool["description"], "Reads a file.");
    let long = "word ".repeat(60);
    let tool = compact(json!({"type": "object"}), &long);
    let text = tool["description"].as_str().unwrap();
    assert_eq!(text.chars().count(), 140);
    assert!(text.ends_with("word…"), "{text}");
}

#[test]
fn compaction_keeps_id_only_when_a_ref_needs_it() {
    let without_ref = compact(
        json!({"type": "object", "properties": {"a": {"$id": "urn:a", "type": "string"}}}),
        "d",
    );
    assert!(without_ref["inputSchema"]["properties"]["a"]
        .get("$id")
        .is_none());
    let with_ref = compact(
        json!({"type": "object", "properties": {
            "a": {"$id": "urn:a", "type": "string"},
            "b": {"anyOf": [{"$ref": "urn:a"}, {"type": "null"}]}}}),
        "d",
    );
    assert_eq!(with_ref["inputSchema"]["properties"]["a"]["$id"], "urn:a");
}

#[test]
fn unchanged_output_is_not_modified() {
    use mcp_moat_core::TokenOptimizer;
    let policy = PolicyEngine::new(PolicyConfig {
        max_output_bytes: Some(100),
        ..PolicyConfig::default()
    })
    .unwrap();
    let line = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "short"}]}}).to_string();
    let (out, stats) = TokenOptimizer::optimize_line(&line, &policy);
    assert!(!stats.modified());
    assert_eq!(stats.outputs_truncated, 0);
    let _ = out;
}

#[test]
fn applying_a_preset_twice_adds_each_entry_once() {
    let mut config: PolicyConfig = toml::from_str(
        r#"
[presets.custom]
blocked_commands_regex = ["^danger"]
custom_always_allow_tools = ["peek"]
custom_command_keys = ["recipe"]
hidden_tools = ["secret_tool"]
"#,
    )
    .unwrap();
    config.apply_preset("custom").unwrap();
    config.apply_preset("CUSTOM").unwrap();
    let once = |list: &[String], item: &str| list.iter().filter(|x| *x == item).count() == 1;
    assert!(once(&config.blocked_commands_regex, "^danger"));
    assert!(once(&config.custom_always_allow_tools, "peek"));
    assert!(once(&config.custom_command_keys, "recipe"));
    assert!(once(&config.hidden_tools, "secret_tool"));
}

fn map_tool() -> Value {
    json!({"tools": [{"name": "m", "description": "Map tool.", "inputSchema": {
        "type": "object", "required": ["k"], "additionalProperties": {"type": "integer"},
        "properties": {"kwargs": {"type": "string"}, "k": {"type": ["string", "null"]}}}}]})
}

#[test]
fn stubs_carry_descriptions_and_avoid_the_kwargs_name() {
    let py = render(&map_tool(), &engine(), CodegenFormat::Python)
        .unwrap()
        .output;
    assert!(py.contains(
        "async def m(k: str | None, kwargs: str = ..., **kwargs_2: int) -> Any:\n    \"\"\"Map tool.\"\"\""
    ), "{py}");
    let ts = render(&map_tool(), &engine(), CodegenFormat::TypeScript)
        .unwrap()
        .output;
    assert!(ts.contains("  /** Map tool. */\n  function m("), "{ts}");
}

#[test]
fn compact_markdown_lists_tools_as_a_table() {
    let md = render(&map_tool(), &engine(), CodegenFormat::CompactMarkdown)
        .unwrap()
        .output;
    assert!(
        md.starts_with("| Tool | Arguments | Summary |\n| :--- | :--- | :--- |\n"),
        "{md}"
    );
    assert!(
        md.contains("| `m` | `k:") && md.contains(", kwargs?:string` | Map tool. |"),
        "{md}"
    );
}

// ----------------------------------------------------------------- command tokenizer & rules

#[test]
fn command_matcher_handles_flags_wrappers_limits_and_contiguous_args() {
    use mcp_moat_core::{Decision, ToolCallParams};

    let engine = PolicyEngine::new(PolicyConfig {
        blocked_commands: vec![
            "".into(),
            "rm -rf /".into(),
            "mkfs".into(),
            "format c:".into(),
            "powershell -n".into(),
            "curl -e".into(),
            "git push --force main".into(),
        ],
        blocked_commands_regex: vec![r"^forbidden\s+exact$".into()],
        ..PolicyConfig::default()
    })
    .unwrap();

    let eval = |cmd: &str| {
        engine.evaluate_tool_call(&ToolCallParams {
            name: "bash".into(),
            arguments: Some(json!({ "command": cmd })),
        })
    };

    // POSIX short-flag expansion + path/root equivalence + wrappers + separators
    for blocked in [
        "rm -fr /",
        "/bin/rm --recursive --force //",
        r"rm -r -f \*",
        "rm -rf /*",
        r#"python -c "rm -rf /""#,
        r"python -c rm\ -rf\ /",
        "echo ok; rm -rf /",
        "echo ok\nrm -rf /",
        "echo `mkfs.ext4 /dev/sda`",
        r"C:\Windows\System32\format.com C:",
        "git push -f main",
        "git push --force main",
        "forbidden exact",
    ] {
        assert!(
            matches!(eval(blocked), Decision::Block(_)),
            "expected Block for {blocked:?}, got {:?}",
            eval(blocked)
        );
    }

    // Empty rule, non-contiguous args, non-POSIX flag protection, versioned vs prefix names
    for ask in [
        "echo harmless",
        "git push -f other main",
        "git push main",
        "powershell -NoProfile -Command Get-Date",
        "curl /e https://example.test",
        "unmkfs /dev/sda",
        r"notepad C:\Windows\System32\file.txt",
    ] {
        assert!(
            matches!(eval(ask), Decision::AskOperator { .. }),
            "expected AskOperator for {ask:?}, got {:?}",
            eval(ask)
        );
    }

    // Analysis budget / size limits fail closed (Block)
    let huge = format!("echo {}", "a".repeat(70 * 1024));
    assert!(matches!(eval(&huge), Decision::Block(_)));

    let many_wrappers = "sh -c ".repeat(20) + "echo ok";
    assert!(matches!(eval(&many_wrappers), Decision::Block(_)));
}

#[test]
fn codegen_schema_is_nullable_handles_flag_and_null_type_arrays() {
    let tools = json!({
        "tools": [{
            "name": "null_cases",
            "inputSchema": {
                "type": "object",
                "required": ["flag_true", "flag_false", "type_null", "type_array"],
                "properties": {
                    "flag_true": {"enum": ["a", "b"], "nullable": true},
                    "flag_false": {"enum": ["a", "b"], "nullable": false},
                    "type_null": {"enum": [null], "type": "null"},
                    "type_array": {"enum": ["x"], "type": ["string", "null"]}
                }
            }
        }]
    });
    let ts = render(&tools, &engine(), CodegenFormat::TypeScript)
        .unwrap()
        .output;
    assert!(ts.contains("flag_false: \"a\" | \"b\";"), "{ts}");
    assert!(ts.contains("flag_true: \"a\" | \"b\" | null;"), "{ts}");
    assert!(ts.contains("type_array: \"x\" | null;"), "{ts}");
    assert!(ts.contains("type_null: null }"), "{ts}");

    let py = render(&tools, &engine(), CodegenFormat::Python)
        .unwrap()
        .output;
    assert!(py.contains("flag_false: Literal[\"a\", \"b\"]"), "{py}");
    assert!(
        py.contains("flag_true: Literal[\"a\", \"b\"] | None"),
        "{py}"
    );
    assert!(py.contains("type_array: Literal[\"x\"] | None"), "{py}");
    assert!(py.contains("type_null: None"), "{py}");
}

#[test]
fn optimize_line_fast_paths_preserve_unmatched_and_non_result_messages() {
    use mcp_moat_core::TokenOptimizer;

    let idle = PolicyEngine::new(PolicyConfig {
        max_output_bytes: Some(0),
        ..PolicyConfig::default()
    })
    .unwrap();
    let content_line =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "hello world"}]}})
            .to_string();
    let (out, stats) = TokenOptimizer::optimize_line(&content_line, &idle);
    assert_eq!(out, content_line);
    assert!(!stats.modified());

    let bounded = PolicyEngine::new(PolicyConfig {
        max_output_bytes: Some(4),
        ..PolicyConfig::default()
    })
    .unwrap();
    let resource_line =
        json!({"jsonrpc": "2.0", "id": 2, "result": {"contents": [{"uri": "file:///a", "text": "abcdef"}]}})
            .to_string();
    let (res_out, res_stats) = TokenOptimizer::optimize_line(&resource_line, &bounded);
    assert!(res_stats.modified());
    assert_eq!(res_stats.outputs_truncated, 1);
    assert!(res_out.contains("truncated 2 bytes"), "{res_out}");

    // Tools list line without compact_schemas/hidden_tools, plus malformed/non-result JSON
    for passthrough in [
        json!({"jsonrpc": "2.0", "id": 3, "result": {"tools": [{"name": "a"}]}}).to_string(),
        json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"content": "123456"}})
            .to_string(),
        "{not valid json \"content\"".to_string(),
    ] {
        let (p_out, p_stats) = TokenOptimizer::optimize_line(&passthrough, &bounded);
        assert_eq!(p_out, passthrough);
        assert!(!p_stats.modified());
    }
}

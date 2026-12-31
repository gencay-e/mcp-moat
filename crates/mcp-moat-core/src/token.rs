use crate::policy::PolicyEngine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Statistics returned by a single pass of the TokenOptimizer on an outbound JSON-RPC line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenOptimizationStats {
    pub original_bytes: usize,
    pub optimized_bytes: usize,
    pub tools_pruned: usize,
    pub schemas_compacted: usize,
    pub outputs_truncated: usize,
}

impl TokenOptimizationStats {
    pub fn bytes_saved(&self) -> usize {
        self.original_bytes.saturating_sub(self.optimized_bytes)
    }

    pub fn modified(&self) -> bool {
        self.tools_pruned > 0 || self.schemas_compacted > 0 || self.outputs_truncated > 0
    }
}

pub use crate::codegen::{CodegenFormat, CodegenReport};

/// Safely slices a UTF-8 string up to `max_bytes` without panicking on multi-byte codepoints.
pub fn truncate_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Compacts a human-readable description to its concise first sentence or `max_chars` characters.
pub fn compact_description(desc: &str, max_chars: usize) -> String {
    let collapsed: String = desc.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return collapsed;
    }

    // Extract first sentence if it ends reasonably early
    let first_sentence = if let Some(idx) = collapsed.find(". ") {
        &collapsed[..=idx]
    } else {
        collapsed.as_str()
    };

    if first_sentence.chars().count() <= max_chars {
        return first_sentence.to_string();
    }

    let truncated: String = first_sentence
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect();
    format!("{}…", truncated.trim_end())
}

fn schema_has_ref(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            if map.contains_key("$ref") {
                return true;
            }
            map.values().any(schema_has_ref)
        }
        Value::Array(arr) => arr.iter().any(schema_has_ref),
        _ => false,
    }
}

/// Recursively strips redundant JSON Schema metadata (`$schema` when it names the default Draft
/// 2020-12, `title`, `examples`, `default`,
/// `$comment`, and `$id` when no `$ref` exists) and compacts verbose property descriptions.
fn is_draft_2020_12(uri: &str) -> bool {
    let uri = uri.trim_end_matches('#');
    uri == "https://json-schema.org/draft/2020-12/schema"
        || uri == "http://json-schema.org/draft/2020-12/schema"
}

fn slim_json_schema(schema: &mut Value, max_prop_desc_chars: usize) {
    let preserve_ids = schema_has_ref(schema);
    slim_json_schema_inner(schema, max_prop_desc_chars, preserve_ids);
}

fn slim_json_schema_inner(schema: &mut Value, max_prop_desc_chars: usize, preserve_ids: bool) {
    if let Value::Object(map) = schema {
        // A schema without `$schema` means Draft 2020-12 in MCP; any other dialect must stay named.
        if map
            .get("$schema")
            .and_then(Value::as_str)
            .is_some_and(is_draft_2020_12)
        {
            map.remove("$schema");
        }
        map.remove("title");
        map.remove("examples");
        map.remove("default");
        if !preserve_ids {
            map.remove("$id");
        }
        map.remove("$comment");

        if let Some(Value::String(desc)) = map.get_mut("description") {
            let compacted = compact_description(desc, max_prop_desc_chars);
            if compacted.is_empty() {
                map.remove("description");
            } else {
                *desc = compacted;
            }
        }

        // Remove empty `required: []`
        if let Some(Value::Array(req)) = map.get("required") {
            if req.is_empty() {
                map.remove("required");
            }
        }

        for defs_key in ["properties", "$defs", "definitions"] {
            if let Some(Value::Object(props)) = map.get_mut(defs_key) {
                for (_prop_name, prop_schema) in props.iter_mut() {
                    slim_json_schema_inner(prop_schema, max_prop_desc_chars, preserve_ids);
                }
            }
        }

        if let Some(items) = map.get_mut("items") {
            slim_json_schema_inner(items, max_prop_desc_chars, preserve_ids);
        }

        if let Some(ap) = map.get_mut("additionalProperties") {
            if ap.is_object() {
                slim_json_schema_inner(ap, max_prop_desc_chars, preserve_ids);
            }
        }

        for combinator in ["anyOf", "oneOf", "allOf"] {
            if let Some(Value::Array(arr)) = map.get_mut(combinator) {
                for sub in arr.iter_mut() {
                    slim_json_schema_inner(sub, max_prop_desc_chars, preserve_ids);
                }
            }
        }
    }
}

/// TokenOptimizer compacts outbound MCP JSON-RPC responses in-flight:
/// 1. Prunes `hidden_tools` and (when `read_only` + `compact_schemas` are active) modifying tools from `tools/list`.
/// 2. Compacts bloated `tools/list` descriptions and `inputSchema` ASTs (`compact_schemas`).
/// 3. Enforces a context-window budget (`max_output_bytes`) on `tools/call` and `resources/read` outputs.
pub struct TokenOptimizer;

impl TokenOptimizer {
    /// Optimizes a single outbound JSON-RPC line according to policy settings.
    pub fn optimize_line(line: &str, policy: &PolicyEngine) -> (String, TokenOptimizationStats) {
        let cfg = policy.config();
        let has_hidden = !cfg.hidden_tools.is_empty();
        let do_schema_compact = cfg.compact_schemas;
        let max_out = cfg.max_output_bytes.filter(|&b| b > 0);

        let mut stats = TokenOptimizationStats {
            original_bytes: line.len(),
            optimized_bytes: line.len(),
            ..Default::default()
        };

        // Fast-path exit when no token optimization features are active
        if !has_hidden && !do_schema_compact && max_out.is_none() {
            return (line.to_string(), stats);
        }

        // Fast substring check before parsing JSON AST (disabled when `\u` escapes or duplicate
        // keys could hide `"tools"`, `"content"`, `"contents"`, or `"structuredContent"`).
        let has_unicode_escape = line.contains(r"\u");
        let maybe_tools_list =
            (has_hidden || do_schema_compact) && (has_unicode_escape || line.contains("\"tools\""));
        let maybe_content_output = max_out.is_some()
            && (has_unicode_escape
                || line.contains("\"content\"")
                || line.contains("\"contents\"")
                || line.contains("\"structuredContent\""));

        if !maybe_tools_list && !maybe_content_output {
            return (line.to_string(), stats);
        }

        let force_reserialize = crate::protocol::has_duplicate_json_keys(line);

        let mut root: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return (line.to_string(), stats),
        };

        let result_obj = match root.get_mut("result").and_then(|r| r.as_object_mut()) {
            Some(obj) => obj,
            None => {
                if force_reserialize {
                    return (
                        serde_json::to_string(&root).unwrap_or_else(|_| line.to_string()),
                        stats,
                    );
                }
                return (line.to_string(), stats);
            }
        };

        // 1. Handle `tools/list` response optimization
        if maybe_tools_list {
            if let Some(Value::Array(tools)) = result_obj.get_mut("tools") {
                let initial_len = tools.len();
                tools.retain(|tool| {
                    let name = tool
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or_default();
                    if policy.is_tool_hidden(name) {
                        return false;
                    }
                    if do_schema_compact && cfg.read_only && policy.is_modifying_tool(name) {
                        return false;
                    }
                    true
                });
                stats.tools_pruned = initial_len.saturating_sub(tools.len());

                if do_schema_compact {
                    for tool in tools.iter_mut() {
                        if let Value::Object(tmap) = tool {
                            if let Some(Value::String(desc)) = tmap.get_mut("description") {
                                *desc = compact_description(desc, 140);
                            }
                            if let Some(schema) = tmap.get_mut("inputSchema") {
                                slim_json_schema(schema, 80);
                            }
                            // Preserve `annotations` (readOnlyHint / destructiveHint / openWorldHint)
                            // so MCP clients keep safety metadata.
                            stats.schemas_compacted += 1;
                        }
                    }
                }
            }
        }

        // 2. Handle `tools/call` (`result.content`) & `resources/read` (`result.contents`) budget
        // using a shared remaining budget across items.
        if let Some(limit) = max_out {
            let mut remaining = limit;
            for key in ["content", "contents"] {
                if let Some(Value::Array(items)) = result_obj.get_mut(key) {
                    for item in items.iter_mut() {
                        // Check both plain text and embedded resource text against the shared budget.
                        for pointer in ["/text", "/resource/text"] {
                            if let Some(Value::String(text)) = item.pointer_mut(pointer) {
                                if stats.outputs_truncated > 0 {
                                    // One note is enough; one for each block would add text.
                                    if !text.is_empty() {
                                        text.clear();
                                        stats.outputs_truncated += 1;
                                    }
                                } else if text.len() > remaining {
                                    let safe_prefix =
                                        truncate_utf8_safe(text, remaining).to_string();
                                    let excess = text.len() - safe_prefix.len();
                                    *text = format!(
                                        "{}\n...[MCP-MOAT TOKEN GUARD: truncated {} bytes (context budget: {} bytes). Refine query or use line ranges.]",
                                        safe_prefix, excess, limit
                                    );
                                    remaining = 0;
                                    stats.outputs_truncated += 1;
                                } else {
                                    remaining = remaining.saturating_sub(text.len());
                                }
                            }
                        }
                    }
                }
            }
        }

        // The same text again as structured data. Measure without allocating a full string.
        if let (Some(limit), Some(structured)) = (max_out, result_obj.get_mut("structuredContent"))
        {
            if json_serialized_len(structured) > limit {
                let mut budget = limit;
                fit_budget(structured, &mut budget);
                if stats.outputs_truncated == 0 {
                    // Without the note, an empty value would look like a real one.
                    let content = result_obj
                        .entry("content")
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Some(content) = content.as_array_mut() {
                        content.push(json!({"type": "text",
                            "text": "[MCP-MOAT TOKEN GUARD: structuredContent truncated]"}));
                    }
                }
                stats.outputs_truncated += 1;
            }
        }

        if stats.modified() || force_reserialize {
            if let Ok(serialized) = serde_json::to_string(&root) {
                stats.optimized_bytes = serialized.len();
                return (serialized, stats);
            }
        }

        (line.to_string(), stats)
    }

    /// Compiles `tools/list` into Code-Mode declarations; see [`crate::codegen::render`].
    pub fn compile_code_mode(
        tools_payload: &Value,
        policy: &PolicyEngine,
        format: CodegenFormat,
    ) -> Result<CodegenReport, String> {
        crate::codegen::render(tools_payload, policy, format)
    }
}

fn json_serialized_len(value: &Value) -> usize {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    let _ = serde_json::to_writer(&mut counter, value);
    counter.0
}

/// Cuts structured data to about `budget` bytes (plus bounded metadata `slack`). Lists lose
/// their last items, long strings their end, and oversized keys/containers are dropped once budget
/// and slack are exhausted.
fn fit_budget(value: &mut Value, budget: &mut usize) {
    let mut slack = 256usize;
    fit_budget_inner(value, budget, &mut slack);
}

fn fit_budget_inner(value: &mut Value, budget: &mut usize, slack: &mut usize) {
    const SHORT: usize = 64;
    match value {
        Value::String(text) if *budget == 0 => {
            if text.len() <= SHORT && *slack >= text.len() {
                *slack -= text.len();
            } else {
                text.clear();
            }
        }
        Value::String(text) if text.len() > SHORT.max(*budget) => {
            *text = format!(
                "{}\n...[MCP-MOAT TOKEN GUARD: truncated]",
                truncate_utf8_safe(text, *budget)
            );
            *budget = 0;
        }
        Value::String(text) => *budget = budget.saturating_sub(text.len()),
        Value::Array(items) => {
            let mut kept = 0;
            while kept < items.len() && *budget > 0 {
                fit_budget_inner(&mut items[kept], budget, slack);
                *budget = budget.saturating_sub(2);
                kept += 1;
            }
            items.truncate(kept);
        }
        Value::Object(map) => {
            // An object this large is a list by name, not a set of fields.
            let is_list = map.len() > 100;
            map.retain(|key, value| {
                let key_cost = key.len().saturating_add(4);
                if *budget == 0 {
                    if is_list || key_cost > *slack {
                        return false;
                    }
                    *slack -= key_cost;
                    fit_budget_inner(value, budget, slack);
                    !(matches!(value, Value::Object(_) | Value::Array(_))
                        && *budget == 0
                        && *slack == 0)
                } else {
                    if key_cost > budget.saturating_add(*slack) {
                        return false;
                    }
                    if key_cost > *budget {
                        *slack -= key_cost - *budget;
                        *budget = 0;
                    } else {
                        *budget -= key_cost;
                    }
                    fit_budget_inner(value, budget, slack);
                    true
                }
            });
        }
        _ => {
            if *budget > 0 {
                *budget = budget.saturating_sub(4);
            } else {
                *slack = slack.saturating_sub(4);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyConfig;

    fn sample_bloated_tools_response() -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "read_file",
                        "description": "Reads the complete contents of a file from the filesystem. This tool handles various text encodings and returns detailed error messages if the file cannot be read or does not exist inside the workspace.",
                        "inputSchema": {
                            "$schema": "http://json-schema.org/draft-07/schema#",
                            "title": "ReadFileParameters",
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "title": "FilePath",
                                    "description": "The full or relative path to the file on disk that should be read by the MCP filesystem server. Must be within allowed directories.",
                                    "examples": ["./README.md", "src/main.rs"]
                                }
                            },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "write_file",
                        "description": "Writes or overwrites a file on the filesystem with new content. Use with caution as existing contents will be lost permanently.",
                        "inputSchema": {
                            "$schema": "http://json-schema.org/draft-07/schema#",
                            "type": "object",
                            "properties": {
                                "path": { "type": "string", "description": "Target path to write." },
                                "content": { "type": "string", "description": "Text content to write." }
                            },
                            "required": ["path", "content"]
                        }
                    },
                    {
                        "name": "delete_file",
                        "description": "Permanently deletes a file from the disk.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" }
                            },
                            "required": ["path"]
                        }
                    }
                ]
            }
        })
    }

    #[test]
    fn output_budget_covers_structured_content() {
        let policy = PolicyEngine::new(PolicyConfig {
            max_output_bytes: Some(50),
            ..PolicyConfig::default()
        })
        .unwrap();
        let text = "x".repeat(5000);
        let line = json!({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": text}],
            "structuredContent": {"content": text, "lines": [text, 7]},
        }})
        .to_string();
        let (out, _) = TokenOptimizer::optimize_line(&line, &policy);
        assert!(out.len() < 700, "{}", out.len());
        let out: Value = serde_json::from_str(&out).unwrap();
        assert!(out["result"]["structuredContent"]["lines"].is_array());

        // Many small values, and a text part that is short enough by itself.
        let line = json!({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": "ok"}],
            "structuredContent": {"items": vec![json!({"n": 1, "s": "abc"}); 5000], "total": 5000},
        }})
        .to_string();
        let (out, stats) = TokenOptimizer::optimize_line(&line, &policy);
        assert!(
            out.len() < 700 && stats.outputs_truncated == 1,
            "{}",
            out.len()
        );
        let out: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(out["result"]["structuredContent"]["total"], json!(5000));
        assert!(out["result"]["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains("truncated"));
    }

    #[test]
    fn output_budget_covers_embedded_resources() {
        let policy = PolicyEngine::new(PolicyConfig {
            max_output_bytes: Some(100),
            ..PolicyConfig::default()
        })
        .unwrap();
        let resource =
            json!({"type": "resource", "resource": {"uri": "a:b", "text": "x".repeat(5000)}});
        let line = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [resource]}});
        let (out, _) = TokenOptimizer::optimize_line(&line.to_string(), &policy);
        assert!(out.len() < 500 && out.contains("truncated"), "{out}");
    }

    #[test]
    fn test_schema_compaction_and_read_only_pruning() {
        let cfg = PolicyConfig {
            compact_schemas: true,
            read_only: true,
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::new(cfg).unwrap();

        let raw_line = serde_json::to_string(&sample_bloated_tools_response()).unwrap();
        let (optimized_line, stats) = TokenOptimizer::optimize_line(&raw_line, &policy);

        // write_file and delete_file must be pruned because read_only = true and compact_schemas = true
        assert_eq!(stats.tools_pruned, 2);
        assert_eq!(stats.schemas_compacted, 1);
        assert!(stats.bytes_saved() > 400);

        let parsed: Value = serde_json::from_str(&optimized_line).unwrap();
        let tools = parsed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "read_file");
        // title and examples are stripped; a Draft-07 `$schema` is kept because it changes the
        // meaning of the schema (MCP defaults to 2020-12)
        assert_eq!(
            tools[0]["inputSchema"]["$schema"],
            "http://json-schema.org/draft-07/schema#"
        );
        assert!(tools[0]["inputSchema"].get("title").is_none());
        assert!(tools[0]["inputSchema"]["properties"]["path"]
            .get("examples")
            .is_none());
    }

    #[test]
    fn test_hidden_tools_pruned_from_tools_list() {
        let cfg = PolicyConfig {
            hidden_tools: vec!["delete_file".to_string()],
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::new(cfg).unwrap();

        let raw_line = serde_json::to_string(&sample_bloated_tools_response()).unwrap();
        let (optimized_line, stats) = TokenOptimizer::optimize_line(&raw_line, &policy);

        assert_eq!(stats.tools_pruned, 1);
        let parsed: Value = serde_json::from_str(&optimized_line).unwrap();
        let tools = parsed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert!(tools.iter().all(|t| t["name"] != "delete_file"));
    }

    #[test]
    fn test_output_budget_truncation_utf8_safe() {
        let cfg = PolicyConfig {
            max_output_bytes: Some(30),
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::new(cfg).unwrap();

        let resp = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": "Hello world! äöüß🔥 This is a very long tool output that has to be shortened."
                    }
                ]
            }
        });
        let raw_line = serde_json::to_string(&resp).unwrap();
        let (optimized_line, stats) = TokenOptimizer::optimize_line(&raw_line, &policy);

        assert_eq!(stats.outputs_truncated, 1);
        let parsed: Value = serde_json::from_str(&optimized_line).unwrap();
        let text = parsed["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("[MCP-MOAT TOKEN GUARD: truncated"));
    }

    #[test]
    fn test_codegen_typescript_and_python_savings() {
        let cfg = PolicyConfig {
            read_only: true,
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::new(cfg).unwrap();
        let payload = sample_bloated_tools_response();

        let ts_report =
            TokenOptimizer::compile_code_mode(&payload, &policy, CodegenFormat::TypeScript)
                .unwrap();
        assert_eq!(ts_report.tools_included, 1);
        assert_eq!(ts_report.tools_filtered, 2);
        assert!(ts_report.output.contains("declare namespace mcp {"));
        assert!(ts_report
            .output
            .contains("function read_file(args: { path: string }): Promise<unknown>;"));
        assert!(!ts_report.output.contains("write_file"));
        assert!(ts_report.savings_percent > 60.0);

        let py_report =
            TokenOptimizer::compile_code_mode(&payload, &policy, CodegenFormat::Python).unwrap();
        assert!(py_report
            .output
            .contains("async def read_file(path: str) -> Any:"));
    }

    #[test]
    fn utf8_truncation_reports_exact_dropped_bytes() {
        let cfg = PolicyConfig {
            max_output_bytes: Some(3),
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::new(cfg).unwrap();
        // "ab🙂Z" = 2 + 4 + 1 = 7 bytes; budget 3 keeps "ab" (2 bytes) -> 5 dropped bytes.
        let resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{ "type": "text", "text": "ab\u{1f642}Z" }]
            }
        });
        let (out, stats) =
            TokenOptimizer::optimize_line(&serde_json::to_string(&resp).unwrap(), &policy);
        assert_eq!(stats.outputs_truncated, 1);
        let parsed: Value = serde_json::from_str(&out).unwrap();
        let text = parsed["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("ab\n"));
        assert!(text.contains("truncated 5 bytes"), "got: {text}");
    }

    #[test]
    fn schema_compaction_preserves_ids_when_refs_exist() {
        let cfg = PolicyConfig {
            compact_schemas: true,
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::new(cfg).unwrap();
        let resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [{
                    "name": "lookup",
                    "inputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "region": { "$ref": "urn:demo:region" },
                            "definition": {
                                "$id": "urn:demo:region",
                                "type": "string",
                                "enum": ["west", "east"]
                            }
                        }
                    }
                }]
            }
        });
        let (out, _) =
            TokenOptimizer::optimize_line(&serde_json::to_string(&resp).unwrap(), &policy);
        let parsed: Value = serde_json::from_str(&out).unwrap();
        let schema = &parsed["result"]["tools"][0]["inputSchema"];
        assert!(schema.get("$schema").is_none());
        assert_eq!(schema["properties"]["definition"]["$id"], "urn:demo:region");
    }

    #[test]
    fn codegen_handles_keywords_collisions_enums_maps_and_optional_nullability() {
        let policy = PolicyEngine::new(PolicyConfig::default()).unwrap();
        let payload = json!({
            "tools": [
                {
                    "name": "lookup-item",
                    "description": "Dash variant",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "class": { "type": "string" },
                            "file-name": { "type": "string" },
                            "file_name": { "type": "string" },
                            "labels": {
                                "type": "array",
                                "items": { "type": "string", "enum": ["red", "blue"] }
                            },
                            "mode": { "enum": ["auto", 4, null, "a\"b"] }
                        },
                        "required": ["class", "labels"]
                    }
                },
                {
                    "name": "lookup_item",
                    "description": "Underscore exact variant",
                    "inputSchema": { "type": "object", "properties": {} }
                },
                {
                    "name": "map_tool",
                    "inputSchema": {
                        "type": "object",
                        "minProperties": 1,
                        "additionalProperties": { "type": "string" }
                    }
                },
                {
                    "name": "paint",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "tone": { "type": "string" },
                            "note": { "type": ["string", "null"] }
                        }
                    }
                }
            ]
        });

        let ts = TokenOptimizer::compile_code_mode(&payload, &policy, CodegenFormat::TypeScript)
            .unwrap()
            .output;
        assert!(ts.contains("function lookup_item_2("), "ts:\n{ts}");
        assert!(
            ts.contains("function lookup_item(): Promise<unknown>;"),
            "ts:\n{ts}"
        );
        assert!(ts.contains("\"file-name\"?: string"), "ts:\n{ts}");
        assert!(ts.contains("labels: (\"red\" | \"blue\")[]"), "ts:\n{ts}");
        assert!(
            ts.contains("mode?: \"auto\" | 4 | null | \"a\\\"b\""),
            "ts:\n{ts}"
        );
        assert!(
            ts.contains("function map_tool(args: Record<string, string>)"),
            "ts:\n{ts}"
        );

        let py = TokenOptimizer::compile_code_mode(&payload, &policy, CodegenFormat::Python)
            .unwrap()
            .output;
        assert!(py.contains("from typing import Any, Literal"), "py:\n{py}");
        assert!(py.contains("async def lookup_item_2("), "py:\n{py}");
        assert!(py.contains("async def lookup_item() -> Any:"), "py:\n{py}");
        assert!(py.contains("class_: str"), "py:\n{py}");
        assert!(py.contains("file_name_2: str = ..."), "py:\n{py}");
        assert!(py.contains("file_name: str = ..."), "py:\n{py}");
        assert!(
            py.contains("labels: list[Literal[\"red\", \"blue\"]]"),
            "py:\n{py}"
        );
        assert!(
            py.contains("mode: Literal[\"auto\", 4, \"a\\\"b\"] | None = ..."),
            "py:\n{py}"
        );
        assert!(
            py.contains("async def map_tool(**kwargs: str) -> Any:"),
            "py:\n{py}"
        );
        assert!(
            py.contains("async def paint(note: str | None = ..., tone: str = ...) -> Any:"),
            "py:\n{py}"
        );
    }

    #[test]
    fn compaction_keeps_non_default_schema_dialects() {
        let policy = PolicyEngine::new(PolicyConfig {
            compact_schemas: true,
            always_allow_tools: vec!["t".into()],
            ..PolicyConfig::default()
        })
        .unwrap();
        for (dialect, kept) in [
            ("https://json-schema.org/draft/2020-12/schema", false),
            ("http://json-schema.org/draft/2020-12/schema#", false),
            ("http://json-schema.org/draft-07/schema#", true),
            ("https://json-schema.org/draft/2019-09/schema", true),
            ("http://json-schema.org/draft-04/schema#", true),
        ] {
            let resp = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{
                "name": "t", "inputSchema": {"$schema": dialect, "type": "object", "title": "T"}}]}});
            let (out, _) =
                TokenOptimizer::optimize_line(&serde_json::to_string(&resp).unwrap(), &policy);
            let schema =
                &serde_json::from_str::<Value>(&out).unwrap()["result"]["tools"][0]["inputSchema"];
            assert_eq!(schema.get("$schema").is_some(), kept, "{dialect}: {schema}");
            assert!(schema.get("title").is_none());
        }
    }

    #[test]
    fn python_stubs_map_renamed_parameters_to_wire_names() {
        let policy = PolicyEngine::new(PolicyConfig {
            always_allow_tools: vec!["lookup-item".into()],
            ..PolicyConfig::default()
        })
        .unwrap();
        let tools = json!({"tools": [{"name": "lookup-item", "inputSchema": {"type": "object",
            "properties": {
                "class": {"type": "string"},
                "file-name": {"type": "string"},
                "file_name": {"type": "string"},
                "plain": {"type": "string"},
                "bad\nkey": {"type": "string"}
            }, "required": ["file-name"]}}]});
        let out = TokenOptimizer::compile_code_mode(&tools, &policy, CodegenFormat::Python)
            .unwrap()
            .output;
        for line in [
            "# MCP param: class_ -> class",
            "# MCP param: file_name_2 -> file-name",
            "# MCP param: bad_key -> bad key",
        ] {
            assert!(out.contains(line), "missing {line:?} in:\n{out}");
        }
        assert!(!out.contains("-> plain"), "{out}");
        assert!(!out.contains("file_name -> file_name"), "{out}");
        // the comments sit between the tool comment and the def they describe
        let def = out.find("async def lookup_item(").unwrap();
        assert!(out.find("# MCP param: class_ -> class").unwrap() < def);
        assert!(out.find("# MCP tool: lookup-item").unwrap() < def);
        assert_python_parses(&out);
    }

    /// External oracle: CPython's own parser must accept the stub.
    fn assert_python_parses(source: &str) {
        let python = ["python3", "python"]
            .into_iter()
            .find(|p| {
                std::process::Command::new(p)
                    .arg("--version")
                    .output()
                    .is_ok()
            })
            .expect("python3 or python is needed for the codegen oracle");
        let mut child = std::process::Command::new(python)
            .args(["-c", "import ast, sys; ast.parse(sys.stdin.read())"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(source.as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "ast.parse rejected:\n{source}"
        );
    }
}

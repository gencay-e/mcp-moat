//! Code-Mode generation: compiles MCP `tools/list` schemas into TypeScript declarations, Python
//! stubs or compact Markdown. Token optimization of live traffic stays in `token`.
use crate::policy::PolicyEngine;
use crate::token::compact_description;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Output format for Code-Mode (Programmatic Tool Calling) schema compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodegenFormat {
    TypeScript,
    Python,
    CompactMarkdown,
}

impl std::str::FromStr for CodegenFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ts" | "typescript" | "d.ts" => Ok(CodegenFormat::TypeScript),
            "py" | "python" => Ok(CodegenFormat::Python),
            "md" | "markdown" | "compact-md" | "skill" => Ok(CodegenFormat::CompactMarkdown),
            other => Err(format!(
                "Unsupported codegen format '{}'. Expected: ts, python, or compact-md",
                other
            )),
        }
    }
}

/// Summary report produced when compiling MCP `tools/list` schemas into Code-Mode stubs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodegenReport {
    pub format: CodegenFormat,
    pub output: String,
    pub raw_bytes: usize,
    pub compiled_bytes: usize,
    pub raw_estimated_tokens: usize,
    pub compiled_estimated_tokens: usize,
    pub savings_percent: f64,
    pub tools_included: usize,
    pub tools_filtered: usize,
}

/// Compiles an MCP `tools/list` JSON payload (a full JSON-RPC response, `{"tools": [...]}` or a
/// bare array) into Code-Mode declarations, leaving out tools the policy hides or forbids.
pub fn render(
    tools_payload: &Value,
    policy: &PolicyEngine,
    format: CodegenFormat,
) -> Result<CodegenReport, String> {
    let tools_arr = tools_payload
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .or_else(|| tools_payload.get("tools").and_then(|t| t.as_array()))
        .or_else(|| tools_payload.as_array())
        .ok_or_else(|| {
            "Expected MCP tools/list JSON containing 'result.tools' or 'tools' array".to_string()
        })?;

    let raw_serialized = serde_json::to_string(tools_arr).unwrap_or_default();
    let raw_bytes = raw_serialized.len();

    let mut allowed_tools = Vec::new();
    let mut tools_filtered = 0usize;

    for tool in tools_arr {
        let name = tool
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        if policy.is_tool_hidden(name)
            || (policy.config().read_only && policy.is_modifying_tool(name))
        {
            tools_filtered += 1;
            continue;
        }
        allowed_tools.push(tool);
    }

    let output = match format {
        CodegenFormat::TypeScript => render_typescript_sdk(&allowed_tools),
        CodegenFormat::Python => render_python_stubs(&allowed_tools),
        CodegenFormat::CompactMarkdown => render_compact_markdown(&allowed_tools),
    };

    let compiled_bytes = output.len();
    let raw_estimated_tokens = raw_bytes.div_ceil(4);
    let compiled_estimated_tokens = compiled_bytes.div_ceil(4);
    let savings_percent = if raw_bytes > 0 && compiled_bytes < raw_bytes {
        ((raw_bytes - compiled_bytes) as f64 / raw_bytes as f64) * 100.0
    } else {
        0.0
    };

    Ok(CodegenReport {
        format,
        output,
        raw_bytes,
        compiled_bytes,
        raw_estimated_tokens,
        compiled_estimated_tokens,
        savings_percent,
        tools_included: allowed_tools.len(),
        tools_filtered,
    })
}

const PYTHON_KEYWORDS: &[&str] = &[
    "False",
    "None",
    "True",
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
    "__debug__",
];

const TS_KEYWORDS: &[&str] = &[
    "arguments",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "eval",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "implements",
    "import",
    "in",
    "instanceof",
    "interface",
    "let",
    "new",
    "null",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "yield",
];

fn sanitize_identifier(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (i, ch) in name.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "tool".to_string()
    } else {
        out
    }
}

const PYTHON_BUILTIN_TYPES: &[&str] = &[
    "Any", "Literal", "str", "int", "float", "bool", "list", "dict",
];

fn sanitize_python_ident(name: &str) -> String {
    let mut ident = sanitize_identifier(name);
    if PYTHON_KEYWORDS.contains(&ident.as_str()) || PYTHON_BUILTIN_TYPES.contains(&ident.as_str()) {
        ident.push('_');
    }
    ident
}

fn sanitize_python_fn_ident(name: &str) -> String {
    sanitize_python_ident(name)
}

fn sanitize_ts_fn_ident(name: &str) -> String {
    let mut ident = sanitize_identifier(name);
    if TS_KEYWORDS.contains(&ident.as_str()) {
        ident.push('_');
    }
    ident
}

fn is_valid_ts_bare_prop(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {
            chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
        }
        _ => false,
    }
}

fn format_ts_prop_key(name: &str) -> String {
    if is_valid_ts_bare_prop(name) {
        name.to_string()
    } else {
        serde_json::to_string(name).unwrap_or_else(|_| "\"prop\"".to_string())
    }
}

/// Resolves sanitized identifiers deterministically without depending on input order:
/// exact matches keep their name first, remaining colliding names receive `_2`, `_3`, ...
fn resolve_unique_identifiers(raw_names: &[&str], sanitizer: fn(&str) -> String) -> Vec<String> {
    use std::collections::HashSet;

    let bases: Vec<String> = raw_names.iter().map(|r| sanitizer(r)).collect();
    let mut used: HashSet<String> = HashSet::new();
    let mut resolved: Vec<Option<String>> = vec![None; raw_names.len()];
    let mut deferred: Vec<usize> = Vec::new();

    for i in 0..raw_names.len() {
        if bases[i] == raw_names[i] && !used.contains(&bases[i]) {
            used.insert(bases[i].clone());
            resolved[i] = Some(bases[i].clone());
        } else {
            deferred.push(i);
        }
    }

    deferred.sort_by(|&a, &b| raw_names[a].cmp(raw_names[b]).then_with(|| a.cmp(&b)));
    for idx in deferred {
        let base = &bases[idx];
        let candidate = if !used.contains(base) {
            base.clone()
        } else {
            let mut n = 2usize;
            loop {
                let try_name = format!("{}_{}", base, n);
                if !used.contains(&try_name) {
                    break try_name;
                }
                n += 1;
            }
        };
        used.insert(candidate.clone());
        resolved[idx] = Some(candidate);
    }

    resolved
        .into_iter()
        .map(|o| o.unwrap_or_else(|| "tool".to_string()))
        .collect()
}

fn push_unique_type(parts: &mut Vec<String>, item: String) {
    if !parts.contains(&item) {
        parts.push(item);
    }
}

fn schema_is_nullable(prop: &Value) -> bool {
    if prop.get("nullable").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    match prop.get("type") {
        Some(Value::String(s)) => s == "null",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("null")),
        _ => false,
    }
}

fn map_single_ts_type(ty: &str, prop: &Value) -> String {
    match ty {
        "string" => "string".to_string(),
        "number" | "integer" => "number".to_string(),
        "boolean" => "boolean".to_string(),
        "null" => "null".to_string(),
        "array" => {
            let item_ts = prop
                .get("items")
                .map(json_type_to_ts)
                .unwrap_or_else(|| "unknown".to_string());
            if item_ts.contains(" | ") || item_ts.contains(" & ") {
                format!("({})[]", item_ts)
            } else {
                format!("{}[]", item_ts)
            }
        }
        "object" => {
            if let Some(ap) = prop.get("additionalProperties").filter(|v| v.is_object()) {
                format!("Record<string, {}>", json_type_to_ts(ap))
            } else {
                "Record<string, unknown>".to_string()
            }
        }
        _ => "unknown".to_string(),
    }
}

fn json_type_to_ts(prop: &Value) -> String {
    if let Some(Value::Array(enums)) = prop.get("enum") {
        let mut literals: Vec<String> = Vec::new();
        for v in enums {
            let mapped = match v {
                Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => "null".to_string(),
                _ => "unknown".to_string(),
            };
            push_unique_type(&mut literals, mapped);
        }
        if schema_is_nullable(prop) {
            push_unique_type(&mut literals, "null".to_string());
        }
        if !literals.is_empty() {
            return literals.join(" | ");
        }
    }

    let mut parts: Vec<String> = Vec::new();
    match prop.get("type") {
        Some(Value::String(s)) => push_unique_type(&mut parts, map_single_ts_type(s, prop)),
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_unique_type(&mut parts, map_single_ts_type(s, prop));
                }
            }
        }
        _ => {}
    }

    if parts.is_empty() {
        if prop
            .get("additionalProperties")
            .is_some_and(|v| v.is_object())
        {
            push_unique_type(&mut parts, map_single_ts_type("object", prop));
        } else {
            push_unique_type(&mut parts, "unknown".to_string());
        }
    }

    if prop.get("nullable").and_then(|v| v.as_bool()) == Some(true) && parts != ["unknown"] {
        push_unique_type(&mut parts, "null".to_string());
    }

    parts.join(" | ")
}

fn map_single_py_type(ty: &str, prop: &Value, uses_literal: &mut bool) -> String {
    match ty {
        "string" => "str".to_string(),
        "integer" => "int".to_string(),
        "number" => "float".to_string(),
        "boolean" => "bool".to_string(),
        "null" => "None".to_string(),
        "array" => {
            let item_py = prop
                .get("items")
                .map(|i| json_type_to_py(i, uses_literal))
                .unwrap_or_else(|| "Any".to_string());
            format!("list[{}]", item_py)
        }
        "object" => {
            if let Some(ap) = prop.get("additionalProperties").filter(|v| v.is_object()) {
                format!("dict[str, {}]", json_type_to_py(ap, uses_literal))
            } else {
                "dict[str, Any]".to_string()
            }
        }
        _ => "Any".to_string(),
    }
}

fn json_type_to_py(prop: &Value, uses_literal: &mut bool) -> String {
    if let Some(Value::Array(enums)) = prop.get("enum") {
        if !enums.is_empty() {
            let mut literal_items: Vec<String> = Vec::new();
            let mut has_null = schema_is_nullable(prop);
            let mut literal_compatible = true;

            for v in enums {
                match v {
                    Value::String(s) => {
                        let esc = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
                        push_unique_type(&mut literal_items, esc);
                    }
                    Value::Bool(b) => {
                        push_unique_type(
                            &mut literal_items,
                            if *b { "True" } else { "False" }.to_string(),
                        );
                    }
                    Value::Number(n) if n.is_i64() || n.is_u64() => {
                        push_unique_type(&mut literal_items, n.to_string());
                    }
                    Value::Null => {
                        has_null = true;
                    }
                    _ => {
                        literal_compatible = false;
                        break;
                    }
                }
            }

            if literal_compatible {
                if literal_items.is_empty() && has_null {
                    return "None".to_string();
                }
                if !literal_items.is_empty() {
                    *uses_literal = true;
                    let lit = format!("Literal[{}]", literal_items.join(", "));
                    return if has_null {
                        format!("{} | None", lit)
                    } else {
                        lit
                    };
                }
            }

            let mut fallback: Vec<String> = Vec::new();
            for v in enums {
                let mapped = match v {
                    Value::String(_) => "str",
                    Value::Bool(_) => "bool",
                    Value::Number(n) if n.is_i64() || n.is_u64() => "int",
                    Value::Number(_) => "float",
                    Value::Null => "None",
                    Value::Array(_) => "list[Any]",
                    Value::Object(_) => "dict[str, Any]",
                };
                push_unique_type(&mut fallback, mapped.to_string());
            }
            if has_null {
                push_unique_type(&mut fallback, "None".to_string());
            }
            if !fallback.is_empty() {
                return fallback.join(" | ");
            }
        }
    }

    let mut parts: Vec<String> = Vec::new();
    match prop.get("type") {
        Some(Value::String(s)) => {
            push_unique_type(&mut parts, map_single_py_type(s, prop, uses_literal));
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_unique_type(&mut parts, map_single_py_type(s, prop, uses_literal));
                }
            }
        }
        _ => {}
    }

    if parts.is_empty() {
        if prop
            .get("additionalProperties")
            .is_some_and(|v| v.is_object())
        {
            push_unique_type(&mut parts, map_single_py_type("object", prop, uses_literal));
        } else {
            push_unique_type(&mut parts, "Any".to_string());
        }
    }

    if prop.get("nullable").and_then(|v| v.as_bool()) == Some(true) && parts != ["Any"] {
        push_unique_type(&mut parts, "None".to_string());
    }

    parts.join(" | ")
}

fn additional_properties_schema(
    schema: Option<&Value>,
    has_named_props: bool,
) -> Option<Option<&Value>> {
    let schema = schema?;
    match schema.get("additionalProperties") {
        Some(Value::Bool(false)) => None,
        Some(ap @ Value::Object(_)) => Some(Some(ap)),
        Some(Value::Bool(true)) => Some(None),
        Some(_) => None,
        None => {
            let min_props = schema
                .get("minProperties")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if !has_named_props && min_props > 0 {
                Some(None)
            } else {
                None
            }
        }
    }
}

fn extract_schema_props(tool: &Value) -> (Option<&Map<String, Value>>, Vec<&str>) {
    let schema = tool.get("inputSchema");
    let props = schema
        .and_then(|s| s.get("properties"))
        .and_then(|p| p.as_object());
    let required: Vec<&str> = schema
        .and_then(|s| s.get("required"))
        .and_then(|r| r.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    (props, required)
}

fn collect_union_members(ty: &str, out: &mut Vec<String>) {
    let mut paren = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    let bytes = ty.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = ty[i..].chars().next().expect("valid utf-8 boundary");
        let ch_len = ch.len_utf8();

        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += ch_len;
            continue;
        }

        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            ' ' if paren == 0
                && angle == 0
                && brace == 0
                && bracket == 0
                && ty[i..].starts_with(" | ") =>
            {
                let part = ty[start..i].trim();
                if !part.is_empty() {
                    push_unique_type(out, part.to_string());
                }
                i += 3;
                start = i;
                continue;
            }
            _ => {}
        }
        i += ch_len;
    }

    let tail = ty[start..].trim();
    if !tail.is_empty() {
        push_unique_type(out, tail.to_string());
    }
}

fn ts_index_value_type(ap_schema: Option<&Value>, named_types: &[(bool, String)]) -> String {
    let ap_val_ty = ap_schema
        .map(json_type_to_ts)
        .unwrap_or_else(|| "unknown".to_string());
    if ap_val_ty == "unknown" || named_types.iter().any(|(_, ty)| ty == "unknown") {
        return "unknown".to_string();
    }

    let mut members = Vec::new();
    collect_union_members(&ap_val_ty, &mut members);
    let mut has_optional = false;
    for (is_req, ty) in named_types {
        collect_union_members(ty, &mut members);
        if !is_req {
            has_optional = true;
        }
    }
    if has_optional {
        push_unique_type(&mut members, "undefined".to_string());
    }
    members.join(" | ")
}

fn render_typescript_sdk(tools: &[&Value]) -> String {
    let mut lines = Vec::new();
    lines.push(
        "// Generated by mcp-moat from the server's tool list. Tools blocked by the policy are left out.".to_string(),
    );
    lines.push("declare namespace mcp {".to_string());

    let raw_names: Vec<&str> = tools
        .iter()
        .map(|t| t.get("name").and_then(|n| n.as_str()).unwrap_or("tool"))
        .collect();
    let resolved_names = resolve_unique_identifiers(&raw_names, sanitize_ts_fn_ident);

    for (idx, tool) in tools.iter().enumerate() {
        let raw_name = raw_names[idx];
        let fn_name = &resolved_names[idx];
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .map(|d| clean_text(&compact_description(d, 120)))
            .unwrap_or_default()
            .replace("*/", "* /");

        let mut comment_parts = Vec::new();
        if !desc.is_empty() {
            comment_parts.push(desc);
        }
        if fn_name != raw_name {
            comment_parts.push(format!(
                "MCP tool: {}",
                clean_text(raw_name).replace("*/", "* /")
            ));
        }
        if !comment_parts.is_empty() {
            lines.push(format!("  /** {} */", comment_parts.join(" | ")));
        }

        let (props_opt, required) = extract_schema_props(tool);
        let has_named = props_opt.is_some_and(|p| !p.is_empty());
        let ap_opt = additional_properties_schema(tool.get("inputSchema"), has_named);

        match (props_opt, ap_opt) {
            (Some(props), extra) if !props.is_empty() => {
                let mut fields = Vec::new();
                let mut named_types = Vec::new();
                for (k, v) in props {
                    let is_req = required.contains(&k.as_str());
                    let opt_mark = if is_req { "" } else { "?" };
                    let ts_ty = json_type_to_ts(v);
                    fields.push(format!("{}{}: {}", format_ts_prop_key(k), opt_mark, ts_ty));
                    named_types.push((is_req, ts_ty));
                }
                if let Some(ap_schema) = extra {
                    fields.push(format!(
                        "[key: string]: {}",
                        ts_index_value_type(ap_schema, &named_types)
                    ));
                }
                let args_ty = format!("{{ {} }}", fields.join("; "));
                lines.push(format!(
                    "  function {}(args: {}): Promise<unknown>;",
                    fn_name, args_ty
                ));
            }
            (_, Some(ap_schema)) => {
                let val_ty = ap_schema
                    .map(json_type_to_ts)
                    .unwrap_or_else(|| "unknown".to_string());
                lines.push(format!(
                    "  function {}(args: Record<string, {}>): Promise<unknown>;",
                    fn_name, val_ty
                ));
            }
            _ => {
                lines.push(format!("  function {}(): Promise<unknown>;", fn_name));
            }
        }
    }

    lines.push("}".to_string());
    lines.join("\n")
}

fn render_python_stubs(tools: &[&Value]) -> String {
    let mut body_lines = Vec::new();
    let mut uses_literal = false;

    let raw_names: Vec<&str> = tools
        .iter()
        .map(|t| t.get("name").and_then(|n| n.as_str()).unwrap_or("tool"))
        .collect();
    let resolved_names = resolve_unique_identifiers(&raw_names, sanitize_python_fn_ident);

    for (idx, tool) in tools.iter().enumerate() {
        let raw_name = raw_names[idx];
        let fn_name = &resolved_names[idx];
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .map(|d| clean_text(&compact_description(d, 120)))
            .unwrap_or_default();

        let (props_opt, required) = extract_schema_props(tool);
        let has_named = props_opt.is_some_and(|p| !p.is_empty());
        let ap_opt = additional_properties_schema(tool.get("inputSchema"), has_named);

        let mut req_params = Vec::new();
        let mut opt_params = Vec::new();
        let mut used_param_names = Vec::new();
        let mut renamed_params = Vec::new();

        if let Some(props) = props_opt {
            let prop_keys: Vec<&str> = props.keys().map(String::as_str).collect();
            let resolved_params = resolve_unique_identifiers(&prop_keys, sanitize_python_ident);

            for (p_idx, (k, v)) in props.iter().enumerate() {
                let py_ident = &resolved_params[p_idx];
                used_param_names.push(py_ident.clone());
                if py_ident != k {
                    renamed_params.push(format!("# MCP param: {} -> {}", py_ident, clean_text(k)));
                }
                let py_ty = json_type_to_py(v, &mut uses_literal);
                if required.contains(&k.as_str()) {
                    req_params.push(format!("{}: {}", py_ident, py_ty));
                } else {
                    opt_params.push(format!("{}: {} = ...", py_ident, py_ty));
                }
            }
        }

        if let Some(ap_schema) = ap_opt {
            let val_py = ap_schema
                .map(|s| json_type_to_py(s, &mut uses_literal))
                .unwrap_or_else(|| "Any".to_string());
            let mut kw = "kwargs".to_string();
            let mut n = 2usize;
            while used_param_names.contains(&kw) {
                kw = format!("kwargs_{}", n);
                n += 1;
            }
            opt_params.push(format!("**{}: {}", kw, val_py));
        }

        req_params.extend(opt_params);
        let sig = req_params.join(", ");
        if fn_name != raw_name {
            body_lines.push(format!("# MCP tool: {}", clean_text(raw_name)));
        }
        body_lines.extend(renamed_params);
        body_lines.push(format!("async def {}({}) -> Any:", fn_name, sig));
        if !desc.is_empty() {
            let safe_desc = desc.replace('\\', "\\\\").replace('"', "\\\"");
            body_lines.push(format!("    \"\"\"{}\"\"\"", safe_desc));
        }
        body_lines.push("    ...".to_string());
        body_lines.push(String::new());
    }

    let mut lines = Vec::new();
    lines.push(
        "# Generated by mcp-moat from the server's tool list. Tools blocked by the policy are left out.".to_string(),
    );
    if uses_literal {
        lines.push("from typing import Any, Literal".to_string());
    } else {
        lines.push("from typing import Any".to_string());
    }
    lines.push(String::new());
    lines.extend(body_lines);

    lines.join("\n").trim_end().to_string()
}

/// Strips NUL, ANSI escape sequences, and invisible/control characters from server-supplied strings.
fn clean_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\u{1b}') {
        out.push_str(before);
        if let Some(csi) = after.strip_prefix('[') {
            let end = csi.find(|c: char| !matches!(c, ' '..='?'));
            rest = match end {
                Some(idx) if csi[idx..].starts_with(|c: char| matches!(c, '@'..='~')) => {
                    &csi[idx + 1..]
                }
                _ => csi,
            };
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out.chars()
        .map(|c| {
            if c == '\0'
                || (c.is_control() && !matches!(c, ' ' | '\t'))
                || matches!(
                    c,
                    '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// A name for a table cell in backticks: characters that would end the cell or inject markup are
/// replaced or escaped.
fn cell(name: &str) -> String {
    clean_text(name)
        .replace(|c: char| c.is_control() || matches!(c, '`' | '|'), "_")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn render_compact_markdown(tools: &[&Value]) -> String {
    let mut lines = Vec::new();
    lines.push("| Tool | Arguments | Summary |".to_string());
    lines.push("| :--- | :--- | :--- |".to_string());

    for tool in tools {
        let raw_name = tool.get("name").and_then(|n| n.as_str()).unwrap_or("tool");
        let desc = tool
            .get("description")
            .and_then(|d| d.as_str())
            .map(|d| clean_text(&compact_description(d, 100)))
            .unwrap_or_default()
            .replace('\\', "\\\\")
            .replace('|', "\\|")
            .replace('<', "&lt;")
            .replace('>', "&gt;");

        let (props_opt, required) = extract_schema_props(tool);
        let args_str = if let Some(props) = props_opt {
            let mut parts = Vec::new();
            for (k, v) in props {
                let is_req = required.contains(&k.as_str());
                let ty = match v.get("type") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("/"),
                    _ => "any".to_string(),
                };
                let ty = if ty.is_empty() { "any".to_string() } else { ty };
                parts.push(format!(
                    "{}{}:{}",
                    cell(k),
                    if is_req { "" } else { "?" },
                    cell(&ty)
                ));
            }
            if parts.is_empty() {
                "-".to_string()
            } else {
                format!("`{}`", parts.join(", "))
            }
        } else {
            "-".to_string()
        };

        lines.push(format!(
            "| `{}` | {} | {} |",
            cell(raw_name),
            args_str,
            desc
        ));
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PolicyConfig, PolicyEngine};
    use serde_json::json;

    #[test]
    fn typescript_named_and_additional_properties_emit_valid_index_signature() {
        let policy = PolicyEngine::new(PolicyConfig {
            always_allow_tools: vec!["mixed_map".into(), "open_map".into(), "pure_map".into()],
            ..PolicyConfig::default()
        })
        .unwrap();
        let tools = json!({
            "tools": [
                {
                    "name": "mixed_map",
                    "inputSchema": {
                        "type": "object",
                        "required": ["k"],
                        "additionalProperties": {"type": "integer"},
                        "properties": {
                            "k": {"type": ["string", "null"]},
                            "opt": {"type": "string"},
                            "labels": {"type": "array", "items": {"type": "string", "enum": ["a", "b"]}}
                        }
                    }
                },
                {
                    "name": "open_map",
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": true,
                        "properties": {"name": {"type": "string"}}
                    }
                },
                {
                    "name": "pure_map",
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": {"type": "number"}
                    }
                }
            ]
        });

        let ts = render(&tools, &policy, CodegenFormat::TypeScript)
            .unwrap()
            .output;
        assert!(!ts.contains("& Record<"), "{ts}");
        assert!(
            ts.contains("function mixed_map(args: { k: string | null; labels?: (\"a\" | \"b\")[]; opt?: string; [key: string]: number | string | null | (\"a\" | \"b\")[] | undefined }): Promise<unknown>;"),
            "{ts}"
        );
        assert!(
            ts.contains("function open_map(args: { name?: string; [key: string]: unknown }): Promise<unknown>;"),
            "{ts}"
        );
        assert!(
            ts.contains("function pure_map(args: Record<string, number>): Promise<unknown>;"),
            "{ts}"
        );
    }

    #[test]
    fn python_escapes_trailing_quotes_in_docstrings_and_avoids_type_shadowing() {
        let policy = PolicyEngine::new(PolicyConfig {
            always_allow_tools: vec!["Any".into(), "list".into(), "after".into()],
            ..PolicyConfig::default()
        })
        .unwrap();
        let tools = json!({
            "tools": [
                {
                    "name": "Any",
                    "description": "Print \"hello\"",
                    "inputSchema": {"type": "object", "properties": {}}
                },
                {
                    "name": "list",
                    "description": "List items",
                    "inputSchema": {"type": "object", "properties": {}}
                },
                {
                    "name": "after",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"items": {"type": "array", "items": {"type": "string"}}}
                    }
                }
            ]
        });

        let py = render(&tools, &policy, CodegenFormat::Python)
            .unwrap()
            .output;
        assert!(py.contains("async def Any_() -> Any:"), "{py}");
        assert!(py.contains("async def list_() -> Any:"), "{py}");
        assert!(py.contains("    \"\"\"Print \\\"hello\\\"\"\"\""), "{py}");
        assert!(py.contains("items: list[str] = ..."), "{py}");
    }
}

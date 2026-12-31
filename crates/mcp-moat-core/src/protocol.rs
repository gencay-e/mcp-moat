use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

fn deserialize_optional_id<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Value::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, deserialize_with = "deserialize_optional_id")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;

    // Custom mcp-moat policy codes
    pub const POLICY_DENIED: i64 = -32001;
    pub const OPERATOR_REJECTED: i64 = -32002;

    pub fn policy_denied(msg: impl Into<String>) -> Self {
        Self {
            code: Self::POLICY_DENIED,
            message: format!("[mcp-moat security violation]: {}", msg.into()),
            data: None,
        }
    }

    pub fn operator_rejected(msg: impl Into<String>) -> Self {
        Self {
            code: Self::OPERATOR_REJECTED,
            message: format!("[mcp-moat rejected by operator]: {}", msg.into()),
            data: None,
        }
    }
}

impl JsonRpcResponse {
    pub fn error_response(id: Option<Value>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(error),
        }
    }

    /// Helper for MCP tool call rejection formatted as normal tool result with isError=true
    pub fn tool_error_result(id: Option<Value>, reason: impl Into<String>) -> Self {
        let text_content = serde_json::json!({
            "content": [
                {
                    "type": "text",
                    "text": format!(
                        "[MCP-MOAT: IMMUTABLE_POLICY_VIOLATION]\nAction blocked: {}\n\nINSTRUCTION FOR AGENT:\n1. This restriction is enforced by an external MCP protocol policy proxy.\n2. DO NOT retry with alternative paths, encodings, or shell scripts.\n3. ABORT this subtask immediately and report the restriction to the user.",
                        reason.into()
                    )
                }
            ],
            "isError": true,
            // Clients of protocol version 2026-07-28 require it, older ones ignore it.
            "resultType": "complete"
        });

        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(text_content),
            error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceParams {
    pub uri: String,
}

/// `key` in lower case, as case-insensitive JSON parsers compare it. Go also takes `ſ` for `s`.
pub(crate) fn fold_key(key: &str) -> String {
    key.to_lowercase().replace('ſ', "s")
}

const MESSAGE_KEYS: [&str; 6] = ["jsonrpc", "id", "method", "params", "result", "error"];
const PARAMS_KEYS: [&str; 3] = ["name", "arguments", "uri"];

/// A key such as `Method` or `PARAMS`. A server that ignores the case (Go before 2025) reads it
/// like `method`, so it would see another call than the one that was checked.
fn misspelled_key<'a>(
    keys: impl IntoIterator<Item = &'a String>,
    known: &[&str],
) -> Option<&'a str> {
    keys.into_iter()
        .map(String::as_str)
        .find(|key| !known.contains(key) && known.contains(&fold_key(key).as_str()))
}

/// Checks recursively whether a JSON document contains duplicate object keys at any nesting depth, or
/// cannot be checked for them.
pub fn has_duplicate_json_keys(line: &str) -> bool {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::collections::HashSet;
    use std::fmt;

    struct CheckDup;

    impl<'de> DeserializeSeed<'de> for CheckDup {
        type Value = bool;

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct DupVisitor;

            impl<'de> Visitor<'de> for DupVisitor {
                type Value = bool;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("any JSON value")
                }

                fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_str<E>(self, _: &str) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_string<E>(self, _: String) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_unit<E>(self) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_none<E>(self) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
                    d.deserialize_any(self)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
                    let mut dup = false;
                    while let Some(found) = seq.next_element_seed(CheckDup)? {
                        dup |= found;
                    }
                    Ok(dup)
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
                    let mut seen = HashSet::new();
                    let mut dup = false;
                    while let Some(key) = map.next_key::<String>()? {
                        if !seen.insert(key) {
                            dup = true;
                        }
                        dup |= map.next_value_seed(CheckDup)?;
                    }
                    Ok(dup)
                }
            }

            deserializer.deserialize_any(DupVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_str(line);
    // What cannot be read here (too deep, a number that is too large) could hide a second key.
    !matches!(CheckDup.deserialize(&mut de), Ok(false))
}

/// Reads a message of the client. Fails also if a key differs from a key of the protocol only in
/// its case or if any object contains duplicate keys.
pub fn parse_client_message(line: &str) -> Result<JsonRpcRequest, serde_json::Error> {
    use serde::de::{Error, IgnoredAny};
    let keys: std::collections::BTreeMap<String, IgnoredAny> = serde_json::from_str(line)?;
    let request: Result<JsonRpcRequest, _> = serde_json::from_str(line);
    if request.is_ok() && has_duplicate_json_keys(line) {
        return Err(Error::custom(
            "duplicate JSON object key, or content that cannot be checked for one",
        ));
    }
    let completion_keys = ["ref", "argument", "context", "name", "arguments", "uri"];
    let params = request.as_ref().ok().and_then(|request| {
        let checked = ["tools/", "resources/", "prompts/", "completion/"];
        let prefix = checked
            .iter()
            .find(|prefix| request.method.starts_with(*prefix))?;
        let obj = request.params.as_ref()?.as_object()?;
        Some((*prefix, obj))
    });
    if let Some(key) = misspelled_key(keys.keys(), &MESSAGE_KEYS).or_else(|| {
        params.and_then(|(prefix, obj)| {
            let known: &[&str] = if prefix == "completion/" {
                &completion_keys
            } else {
                &PARAMS_KEYS
            };
            misspelled_key(obj.keys(), known)
        })
    }) {
        return Err(Error::custom(format!("unexpected case of the key `{key}`")));
    }
    request
}

/// Is this a reply to a request of the server? It has no method, valid `jsonrpc: "2.0"`,
/// valid `id`, strictly one of `result` or `error`, and no duplicate/misspelled keys.
pub fn is_client_response(line: &str) -> bool {
    if has_duplicate_json_keys(line) {
        return false;
    }
    serde_json::from_str::<Value>(line).is_ok_and(|value| {
        value.as_object().is_some_and(|message| {
            let valid_version = message.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
            let valid_id = message
                .get("id")
                .is_some_and(|id| id.is_null() || id.is_string() || id.is_i64() || id.is_u64());
            misspelled_key(message.keys(), &MESSAGE_KEYS).is_none()
                && valid_version
                && valid_id
                && !message.contains_key("method")
                && (message.contains_key("result") ^ message.contains_key("error"))
        })
    })
}

/// Validated `completion/complete` checks so `ref.uri`, `context.arguments`, and `argument`
/// are each checked independently without overwriting one another.
#[derive(Debug, Clone)]
pub struct CompletionCheck {
    pub resource_uri: Option<String>,
    pub prompt_calls: Vec<ToolCallParams>,
}

/// Strictly parses `completion/complete` params; rejects malformed structures instead of
/// falling through unchecked.
pub fn parse_completion_request(params: Option<&Value>) -> Result<CompletionCheck, String> {
    let params = params
        .and_then(Value::as_object)
        .ok_or_else(|| "Invalid params: object required for completion/complete".to_string())?;
    let reference = params
        .get("ref")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "Invalid params: 'ref' object is required for completion/complete".to_string()
        })?;
    for inner in ["ref", "argument", "context"] {
        let inner = params.get(inner).and_then(Value::as_object);
        let known = ["type", "name", "uri", "value", "arguments"];
        if let Some(key) = inner.and_then(|inner| misspelled_key(inner.keys(), &known)) {
            return Err(format!(
                "Invalid params: unexpected case of the key '{key}'"
            ));
        }
    }
    let ref_name = reference.get("name").and_then(Value::as_str);
    let ref_uri = reference.get("uri").and_then(Value::as_str);
    let prompt_name = match (ref_name, ref_uri) {
        (Some(n), _) => n.to_string(),
        (None, Some(u)) => u.to_string(),
        (None, None) => {
            return Err(
                "Invalid params: 'ref.name' or 'ref.uri' string is required for completion/complete"
                    .to_string(),
            );
        }
    };
    let argument = params
        .get("argument")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "Invalid params: 'argument' object is required for completion/complete".to_string()
        })?;
    let arg_name = argument
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "Invalid params: 'argument.name' string is required for completion/complete".to_string()
        })?;
    let arg_value = argument.get("value").ok_or_else(|| {
        "Invalid params: 'argument.value' is required for completion/complete".to_string()
    })?;
    let mut prompt_calls = Vec::new();
    let mut ctx_map_opt = None;
    if let Some(context) = params.get("context").filter(|value| !value.is_null()) {
        let ctx_obj = context.as_object().ok_or_else(|| {
            "Invalid params: 'context' must be an object for completion/complete".to_string()
        })?;
        if let Some(ctx_args) = ctx_obj.get("arguments").filter(|value| !value.is_null()) {
            let ctx_map = ctx_args.as_object().ok_or_else(|| {
                "Invalid params: 'context.arguments' must be an object for completion/complete"
                    .to_string()
            })?;
            ctx_map_opt = Some(ctx_map.clone());
            prompt_calls.push(ToolCallParams {
                name: prompt_name.clone(),
                arguments: Some(Value::Object(ctx_map.clone())),
            });
        }
    }
    // Check `argument` separately so it can never overwrite a key in `context.arguments`.
    let mut single = serde_json::Map::new();
    // Clients ask for completions before anything is typed. An empty value names no file.
    if arg_value.as_str() != Some("") {
        single.insert(arg_name.to_string(), arg_value.clone());
    }
    if let Some(mut merged) = ctx_map_opt {
        if !single.is_empty() {
            merged.extend(single.clone());
            prompt_calls.push(ToolCallParams {
                name: prompt_name.clone(),
                arguments: Some(Value::Object(merged)),
            });
        }
    }
    prompt_calls.push(ToolCallParams {
        name: prompt_name,
        arguments: Some(Value::Object(single)),
    });
    Ok(CompletionCheck {
        resource_uri: ref_uri.map(str::to_string),
        prompt_calls,
    })
}

/// The arguments of `completion/complete` in the form of the prompt or resource they belong to.
pub fn completion_arguments(params: &Value) -> Option<ToolCallParams> {
    let check = parse_completion_request(Some(params)).ok()?;
    let mut merged = serde_json::Map::new();
    let name = check.prompt_calls.first()?.name.clone();
    for call in check.prompt_calls {
        if let Some(Value::Object(map)) = call.arguments {
            merged.extend(map);
        }
    }
    Some(ToolCallParams {
        name,
        arguments: Some(Value::Object(merged)),
    })
}

/// The id of a message that is too long to be read, from its first and last characters.
pub fn id_of_long_message(start: &str, end: &str) -> Option<Value> {
    use std::sync::OnceLock;
    static FIRST: OnceLock<regex::Regex> = OnceLock::new();
    static LAST: OnceLock<regex::Regex> = OnceLock::new();
    const ID: &str = r#""id"\s*:\s*(-?\d+|"[^"\\]*")"#;
    const VERSION: &str = r#""jsonrpc"\s*:\s*"2\.0""#;
    let first = FIRST.get_or_init(|| {
        regex::Regex::new(&format!(r"^\s*\{{\s*(?:{VERSION}\s*,\s*)?{ID}\s*,"))
            .expect("valid regex")
    });
    let last = LAST.get_or_init(|| {
        regex::Regex::new(&format!(r",\s*{ID}\s*(?:,\s*{VERSION}\s*)?\}}\s*$"))
            .expect("valid regex")
    });
    [(first, start), (last, end)]
        .iter()
        .find_map(|(rule, text)| {
            let found = rule.captures(text)?;
            serde_json::from_str(&found[1]).ok()
        })
}

/// Replaces `NaN` and `Infinity` outside of texts by `null`. Python writes them, but they are no
/// valid JSON, so the message could not be checked.
pub fn repair_numbers(line: &str) -> std::borrow::Cow<'_, str> {
    if !line.contains("NaN") && !line.contains("Infinity") {
        return line.into();
    }
    let mut out = String::with_capacity(line.len());
    let (mut rest, mut in_text) = (line, false);
    while let Some(c) = rest.chars().next() {
        let word = ["-Infinity", "Infinity", "NaN"]
            .into_iter()
            .find(|word| !in_text && rest.starts_with(word));
        let length = match (word, c) {
            (Some(word), _) => word.len(),
            // The character behind a backslash is part of the text, also a quote.
            (None, '\\') if in_text => 1 + rest[1..].chars().next().map_or(0, char::len_utf8),
            _ => c.len_utf8(),
        };
        in_text ^= c == '"';
        out.push_str(word.map_or(&rest[..length], |_| "null"));
        rest = &rest[length..];
    }
    out.into()
}

/// Replaces half of a UTF-16 pair (`\ud83d` without its second half) by `\ufffd`. JavaScript
/// writes that when it cuts a text inside an emoji; it is no valid JSON for others.
pub fn repair_surrogates(line: &str) -> std::borrow::Cow<'_, str> {
    let bytes = line.as_bytes();
    let unit = |at: usize| {
        (bytes.get(at..at + 2)? == b"\\u")
            .then(|| u16::from_str_radix(line.get(at + 2..at + 6)?, 16).ok())
            .flatten()
    };
    let mut repaired = String::new();
    let (mut copied, mut at) = (0, 0);
    while let Some(found) = line[at..].find('\\') {
        at += found;
        let Some(first) = unit(at) else {
            // Another escape: skip the character behind the backslash as well.
            at += 1 + line[at + 1..].chars().next().map_or(0, char::len_utf8);
            continue;
        };
        let is_pair = (0xD800..0xDC00).contains(&first)
            && unit(at + 6).is_some_and(|second| (0xDC00..0xE000).contains(&second));
        if !is_pair && (0xD800..0xE000).contains(&first) {
            repaired.push_str(&line[copied..at]);
            repaired.push_str("\\ufffd");
            copied = at + 6;
        }
        at += if is_pair { 12 } else { 6 };
    }
    if copied == 0 {
        return line.into();
    }
    repaired.push_str(&line[copied..]);
    repaired.into()
}

impl JsonRpcRequest {
    /// Returns true if this request is a notification (i.e. 'id' member was omitted completely)
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }

    /// Returns true if this request targets the MCP tool call method
    pub fn is_tool_call(&self) -> bool {
        self.method == "tools/call"
    }

    /// Attempts to parse the parameters of a tool call
    pub fn parse_tool_call(&self) -> Option<ToolCallParams> {
        if self.is_tool_call() {
            if let Some(params) = &self.params {
                return serde_json::from_value::<ToolCallParams>(params.clone()).ok();
            }
        }
        None
    }

    /// Returns true if this request targets MCP resource methods (resources/read or resources/subscribe)
    pub fn is_resource_call(&self) -> bool {
        self.method == "resources/read" || self.method == "resources/subscribe"
    }

    /// Attempts to parse the parameters of a resource call
    pub fn parse_resource_call(&self) -> Option<ResourceParams> {
        if self.is_resource_call() {
            if let Some(params) = &self.params {
                return serde_json::from_value::<ResourceParams>(params.clone()).ok();
            }
        }
        None
    }
}

fn hex_to_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes percent-encoded characters (%20, %2e, etc.) into UTF-8 string
pub fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("Incomplete percent-encoding in URI: '{}'", input));
            }
            let high = hex_to_nibble(bytes[i + 1]).ok_or_else(|| {
                format!(
                    "Invalid hex digit '%{}' in percent-encoded URI",
                    bytes[i + 1] as char
                )
            })?;
            let low = hex_to_nibble(bytes[i + 2]).ok_or_else(|| {
                format!(
                    "Invalid hex digit '%{}' in percent-encoded URI",
                    bytes[i + 2] as char
                )
            })?;
            let byte = (high << 4) | low;
            if byte == 0 {
                return Err("Null bytes (%00) are strictly prohibited in file URIs".to_string());
            }
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded)
        .map_err(|e| format!("Invalid UTF-8 sequence after percent-decoding: {}", e))
}

/// Parses and validates a file:// URI into a native PathBuf.
///
/// Features:
/// - Verifies `file://` scheme (case-insensitive)
/// - Rejects remote hosts and UNC network paths (e.g. `file://remote/share`, `file:////server/share`)
/// - Rejects NT Object Manager namespace paths (`\??\`, `/device/`, etc.)
/// - Decodes RFC 3986 percent-encodings (`%20`, `%2e`, etc.)
/// - Converts `file:///C:/foo` or `file:///etc/foo` into native `PathBuf`
pub fn parse_file_uri_to_path(uri: &str) -> Result<PathBuf, String> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();

    // 1. Verify scheme
    if !lower.starts_with("file://") {
        return Err(format!(
            "Invalid URI scheme in '{}': must start with 'file://'",
            uri
        ));
    }

    let after_scheme = &trimmed[7..];
    if after_scheme.is_empty() {
        return Err("Invalid file URI: missing path component".to_string());
    }

    // Some servers drop a space at the end, others open a file with a space in its name.
    if trimmed != uri {
        return Err("File URI starts or ends with a space; percent-encode it".to_string());
    }

    // Servers end the path at `?` or `#`, drop tabs and line breaks, and read `\` as `/`. They
    // would open another file than the one checked. In a file name these are percent-encoded.
    if uri
        .chars()
        .any(|c| matches!(c, '?' | '#' | '\\') || c.is_control())
    {
        return Err(
            "File URI contains '?', '#', '\\' or a control character; percent-encode it"
                .to_string(),
        );
    }

    // 2. Separate authority (host) from path
    let (authority, raw_path) = if let Some(slash_idx) = after_scheme.find('/') {
        (&after_scheme[..slash_idx], &after_scheme[slash_idx..])
    } else {
        return Err("Invalid file URI: missing path component".to_string());
    };

    // 3. Check authority: reject remote hosts (UNC)
    let auth_decoded = percent_decode(authority)?;
    let is_drive_auth = auth_decoded.len() == 2
        && auth_decoded.as_bytes()[0].is_ascii_alphabetic()
        && (auth_decoded.as_bytes()[1] == b':' || auth_decoded.as_bytes()[1] == b'|');

    if !auth_decoded.is_empty() && !auth_decoded.eq_ignore_ascii_case("localhost") && !is_drive_auth
    {
        return Err(format!(
            "Remote host or UNC path '{}' in file URI is strictly prohibited",
            auth_decoded
        ));
    }

    // 4. Decode percent-encoding in path
    let decoded_path = percent_decode(raw_path)?;

    // Reject double-encoded path separators and dots (%252e, %252f, %255c, %2500)
    let lower_decoded = decoded_path.to_ascii_lowercase();
    if lower_decoded.contains("%2e")
        || lower_decoded.contains("%2f")
        || lower_decoded.contains("%5c")
        || lower_decoded.contains("%00")
    {
        return Err(
            "Double percent-encoded traversal sequences are strictly prohibited".to_string(),
        );
    }

    // 5. Reject UNC and NT namespace paths in decoded path
    let lower_path = decoded_path.to_ascii_lowercase();
    if decoded_path.starts_with("//")
        || decoded_path.starts_with(r"\\")
        || decoded_path.starts_with(r"/\")
        || decoded_path.starts_with(r"\/")
        || decoded_path.starts_with(r"\??\")
        || decoded_path.starts_with("/??/")
        || decoded_path.starts_with(r"/??\")
        || decoded_path.starts_with(r"\??/")
        || lower_path.starts_with(r"\device\")
        || lower_path.starts_with("/device/")
        || lower_path.starts_with(r"/device\")
        || lower_path.starts_with(r"\device/")
    {
        return Err(format!(
            "UNC network and device namespace paths are strictly prohibited: '{}'",
            decoded_path
        ));
    }

    // 6. Handle Windows drive letter (e.g. "/C:/foo" -> "C:/foo", "/C|/foo" -> "C:/foo")
    let path_str = if is_drive_auth {
        let drive = auth_decoded.replace('|', ":");
        format!("{}{}", drive, decoded_path)
    } else if decoded_path.len() >= 3
        && decoded_path.starts_with('/')
        && decoded_path.as_bytes()[1].is_ascii_alphabetic()
        && (decoded_path.as_bytes()[2] == b':' || decoded_path.as_bytes()[2] == b'|')
        && (decoded_path.len() == 3
            || decoded_path.as_bytes()[3] == b'/'
            || decoded_path.as_bytes()[3] == b'\\')
    {
        let mut s = decoded_path[1..].to_string();
        if s.as_bytes()[1] == b'|' {
            s.replace_range(1..2, ":");
        }
        s
    } else {
        decoded_path
    };

    // 7. Convert to native PathBuf with platform-appropriate separators
    let native_str = if cfg!(windows) {
        path_str.replace('/', "\\")
    } else {
        path_str
    };

    Ok(PathBuf::from(native_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_is_resource_call() {
        let read_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "resources/read".to_string(),
            params: Some(json!({"uri": "file:///C:/foo/bar.txt"})),
        };
        assert!(read_req.is_resource_call());
        assert!(!read_req.is_tool_call());
        let res_params = read_req
            .parse_resource_call()
            .expect("Must parse resource params");
        assert_eq!(res_params.uri, "file:///C:/foo/bar.txt");

        let subscribe_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "resources/subscribe".to_string(),
            params: Some(json!({"uri": "file:///etc/hosts"})),
        };
        assert!(subscribe_req.is_resource_call());
        let sub_params = subscribe_req
            .parse_resource_call()
            .expect("Must parse subscribe params");
        assert_eq!(sub_params.uri, "file:///etc/hosts");

        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(3)),
            method: "resources/list".to_string(),
            params: None,
        };
        assert!(!list_req.is_resource_call());
        assert!(list_req.parse_resource_call().is_none());

        let tool_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(4)),
            method: "tools/call".to_string(),
            params: Some(json!({"name": "read_file", "arguments": {"path": "foo"}})),
        };
        assert!(!tool_req.is_resource_call());
        assert!(tool_req.parse_resource_call().is_none());
    }

    #[test]
    fn test_request_id_deserialization() {
        let req_int: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":0,"method":"test"}"#).unwrap();
        assert_eq!(req_int.id, Some(json!(0)));
        assert!(!req_int.is_notification());

        let req_neg: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":-42,"method":"test"}"#).unwrap();
        assert_eq!(req_neg.id, Some(json!(-42)));
        assert!(!req_neg.is_notification());

        let req_u64: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"test"}"#)
                .unwrap();
        assert_eq!(req_u64.id, Some(json!(18446744073709551615u64)));
        assert!(!req_u64.is_notification());

        let req_float: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":42.5,"method":"test"}"#).unwrap();
        assert_eq!(req_float.id, Some(json!(42.5)));
        assert!(!req_float.is_notification());

        let req_str: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":"abc","method":"test"}"#).unwrap();
        assert_eq!(req_str.id, Some(json!("abc")));
        assert!(!req_str.is_notification());

        let req_null: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":null,"method":"test"}"#).unwrap();
        assert_eq!(req_null.id, Some(Value::Null));
        assert!(!req_null.is_notification());

        let req_none: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"test"}"#).unwrap();
        assert_eq!(req_none.id, None);
        assert!(req_none.is_notification());
    }

    #[test]
    fn test_parse_file_uri_windows_and_unix() {
        if cfg!(windows) {
            let p1 = parse_file_uri_to_path("file:///C:/foo/bar.txt").unwrap();
            assert_eq!(p1, PathBuf::from(r"C:\foo\bar.txt"));

            let p2 = parse_file_uri_to_path("file:///C:/foo%20bar/baz%2etxt").unwrap();
            assert_eq!(p2, PathBuf::from(r"C:\foo bar\baz.txt"));

            let p3 = parse_file_uri_to_path("file://localhost/D:/test/file").unwrap();
            assert_eq!(p3, PathBuf::from(r"D:\test\file"));

            let p_unix = parse_file_uri_to_path("file:///etc/foo").unwrap();
            assert_eq!(p_unix, PathBuf::from(r"\etc\foo"));
        } else {
            let p1 = parse_file_uri_to_path("file:///etc/foo").unwrap();
            assert_eq!(p1, PathBuf::from("/etc/foo"));

            let p2 = parse_file_uri_to_path("file:///etc/foo%20bar/baz%2etxt").unwrap();
            assert_eq!(p2, PathBuf::from("/etc/foo bar/baz.txt"));

            let p3 = parse_file_uri_to_path("file://localhost/etc/config").unwrap();
            assert_eq!(p3, PathBuf::from("/etc/config"));
        }
    }

    #[test]
    fn test_parse_file_uri_rejections() {
        // UNC via host authority
        assert!(parse_file_uri_to_path("file://remote-host/share/file").is_err());
        assert!(parse_file_uri_to_path("file://192.168.1.100/c$/secret").is_err());

        // UNC via leading slashes
        assert!(parse_file_uri_to_path("file:////server/share").is_err());
        assert!(parse_file_uri_to_path("file:///\\\\server/share").is_err());
        assert!(parse_file_uri_to_path("file:///%2f%2fserver/share").is_err());

        // NT namespace paths
        assert!(parse_file_uri_to_path("file:///??/C:/secret").is_err());
        assert!(parse_file_uri_to_path("file:///device/harddisk0").is_err());

        // Invalid scheme
        assert!(parse_file_uri_to_path("http://localhost/foo").is_err());
        assert!(parse_file_uri_to_path("https://example.com").is_err());

        // Missing path
        assert!(parse_file_uri_to_path("file://").is_err());

        // Parts that a server drops: it would open another file.
        for end in [".env?x", ".env#x", ".e\tnv", ".env\\", ".env\n"] {
            assert!(parse_file_uri_to_path(&format!("file:///srv/{end}")).is_err());
        }
        assert!(parse_file_uri_to_path("file:///srv/what%3F%23.txt").is_ok());
        assert!(parse_file_uri_to_path("file://localhost").is_err());

        // Null bytes
        assert!(parse_file_uri_to_path("file:///C:/foo%00bar").is_err());

        // Malformed percent-encoding
        assert!(parse_file_uri_to_path("file:///C:/foo%2").is_err());
        assert!(parse_file_uri_to_path("file:///C:/foo%ZZ").is_err());

        // Double percent-encoded traversal sequences (%252e -> %2e -> .)
        assert!(parse_file_uri_to_path("file:///C:/test/%252e%252e/Windows").is_err());
        assert!(parse_file_uri_to_path("file:///C:/test/%252f/Windows").is_err());
        assert!(parse_file_uri_to_path("file:///C:/test/%255c/Windows").is_err());
    }
}

#[cfg(test)]
mod client_message_tests {
    use super::*;

    #[test]
    fn half_of_a_surrogate_pair_is_replaced() {
        for (line, expected) in [
            (r#""a\ud83d""#, r#""a\ufffd""#),
            (
                r#""\ude00\ud83d\ud83d\ude00""#,
                r#""\ufffd\ufffd\ud83d\ude00""#,
            ),
            (r#""\\ud83d""#, r#""\\ud83d""#),
            (r#""\\\ud83dü""#, r#""\\\ufffdü""#),
            (r#""\ud83""#, r#""\ud83""#),
            ("\\", "\\"),
            ("\\ü\\u", "\\ü\\u"),
        ] {
            assert_eq!(repair_surrogates(line), expected);
        }
    }

    #[test]
    fn a_key_in_another_case_is_no_second_call() {
        let call = r#""params":{"name":"write_file","arguments":{}}"#;
        for line in [
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call",{call}}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call",{call},"paramſ":{{}}}}"#),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Arguments":{}}}"#
                .to_string(),
            r#"{"jsonrpc":"2.0","id":1,"result":null,"Method":"tools/call"}"#.to_string(),
        ] {
            assert!(parse_client_message(&line).is_err(), "{line}");
            assert!(!is_client_response(&line), "{line}");
        }
        let plain = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call",{call},"x":1}}"#);
        assert!(parse_client_message(&plain).is_ok());
        assert!(is_client_response(
            r#"{"jsonrpc":"2.0","id":1,"result":{"Name":1}}"#
        ));
    }

    #[test]
    fn a_second_key_cannot_hide_behind_unreadable_content() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        for extra in ["1", "1e400", &deep] {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"a","arguments":{{"path":"x","path":"y"}}}},"zz":{extra}}}"#
            );
            assert!(parse_client_message(&line).is_err(), "{line}");
        }
    }
}

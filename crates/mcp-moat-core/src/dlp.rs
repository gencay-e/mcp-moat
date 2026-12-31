use aho_corasick::AhoCorasick;
use regex::Regex;
use serde_json::Value;

/// The start of everything that moat puts into server output: the placeholder of a masked secret,
/// which can be cut off, and the note about cut output.
pub(crate) const MARKER: &str = "[MCP-MOAT";

const PLACEHOLDER: &str = "[MCP-MOAT-REDACTED-SECRET]";

pub struct DlpEngine {
    patterns: Vec<Regex>,
    keywords: AhoCorasick,
    /// `\u0067`, with more backslashes if it was escaped again. Not for a backslash itself.
    escapes: Regex,
    /// Masks long Base64 runs with mixed character classes. Off by default: it also matches
    /// image and audio data, lockfile hashes, long identifiers and public keys.
    base64_heuristic: bool,
}

impl DlpEngine {
    pub fn new() -> Self {
        let patterns = vec![
            // Private Keys (PKCS#1, PKCS#8, OpenSSH, PGP, etc.) - non-capturing group
            Regex::new(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----").unwrap(),
            // Only the beginning (`head`): the marker, headers such as `Proc-Type:` and Base64 lines
            Regex::new(r#"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----(?:\s|\\r\\n|\\n)+(?:[A-Za-z-]+: [^\n]*?(?:\s|\\r\\n|\\n)+)*(?:[A-Za-z0-9+/=]{16,}(?:(?:\s|\\r\\n|\\n)+|\.\.\.|['"]|\z))+(?:[A-Za-z0-9+/=]+\z)?"#).unwrap(),
            // Only the end (`tail`)
            Regex::new(r"(?:[A-Za-z0-9+/=]{16,}(?:\s|\\r\\n|\\n)+)*[A-Za-z0-9+/=]+(?:\s|\\r\\n|\\n)+-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----").unwrap(),
            // AWS Access Key ID, including temporary session credentials (ASIA...)
            Regex::new(r"(?:\b|\\[nrt])(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            // GitHub Personal Access Token
            Regex::new(r"(?:\b|\\[nrt])ghp_[0-9a-zA-Z]{36,}\b").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])github_pat_[0-9a-zA-Z_]{70,95}\b").unwrap(),
            // OpenAI project, service-account and admin keys
            Regex::new(r"(?:\b|\\[nrt])sk-proj-[A-Za-z0-9_-]{20,}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])sk-svcacct-[A-Za-z0-9_-]{20,}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])sk-admin-[A-Za-z0-9_-]{20,}").unwrap(),
            // DeepSeek API keys (sk- followed by 32 hex characters)
            Regex::new(r"(?:\b|\\[nrt])sk-[0-9a-f]{32}\b").unwrap(),
            // Perplexity API keys (pplx-...)
            Regex::new(r"(?:\b|\\[nrt])pplx-[A-Za-z0-9]{20,}\b").unwrap(),
            // Voyage AI keys: standalone (pa-...) and Atlas (al-, al-eu-, al-us-...)
            Regex::new(r"(?:\b|\\[nrt])pa-[A-Za-z0-9_-]{40,}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])al-[A-Za-z0-9_-]{40,}").unwrap(),
            // Cohere tokens (co_...)
            Regex::new(r"(?:\b|\\[nrt])co_[A-Za-z0-9]{40,}\b").unwrap(),
            // Generic Secret keys (e.g. OpenAI sk-..., Anthropic sk-ant-..., Moonshot/Qwen sk-...)
            Regex::new(r"(?:\b|\\[nrt])sk-[a-zA-Z0-9_-]{20,}").unwrap(),
            // Stripe API Keys (sk_live_..., rk_live_..., sk_test_..., rk_test_...)
            Regex::new(r"(?:\b|\\[nrt])(sk|rk)_(live|test)_[0-9a-zA-Z]{24,}\b").unwrap(),
            // GitHub OAuth and User Tokens (gho_..., ghu_..., ghs_..., ghr_...)
            Regex::new(r"(?:\b|\\[nrt])(gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36,}\b").unwrap(),
            // Stateless GitHub App installation tokens (ghs_<app id>_<JWT>)
            Regex::new(r"(?:\b|\\[nrt])ghs_[0-9]+_[0-9a-zA-Z_-]{3,}(?:\.[0-9a-zA-Z_-]{10,}){2}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])xox[abceprs]-[0-9a-zA-Z-]{24,}").unwrap(),
            // Slack session cookie, URL-encoded or not
            Regex::new(r"(?:\b|\\[nrt])xoxd-(?:[0-9a-zA-Z%+/=_-]|\\/){24,}").unwrap(),
            // Google AI / Cloud API Keys (AIza...)
            Regex::new(r"(?:\b|\\[nrt])AIza[0-9a-zA-Z_-]{30,}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])(?P<mixed>AQ\.[0-9a-zA-Z_-]{30,})").unwrap(),
            // Groq API keys (gsk_...)
            Regex::new(r"(?:\b|\\[nrt])gsk_[0-9a-zA-Z]{20,}\b").unwrap(),
            // Hugging Face Tokens (hf_...)
            Regex::new(r"(?:\b|\\[nrt])hf_[0-9a-zA-Z]{34}\b").unwrap(),
            // GitLab tokens; routable ones end with parts such as `.01.0z1abcdef`
            Regex::new(r"(?:\b|\\[nrt])gl(?:pat|dt|rt|rtr|oas|ptt|cbt|jsrt|ft|imt|agent|wt|soat|ffct|hcat)-[0-9a-zA-Z_-]{20,}(?:\.[0-9a-zA-Z]{2,}){0,2}").unwrap(),
            // NPM Access Tokens (npm_...)
            Regex::new(r"(?:\b|\\[nrt])npm_[0-9a-zA-Z]{32,36}\b").unwrap(),
            // PyPI and TestPyPI API Tokens (pypi-...)
            Regex::new(r"(?:\b|\\[nrt])pypi-AgE[IN][0-9a-zA-Z-_]{50,}").unwrap(),
            // Stripe webhook secrets, GCP OAuth tokens, Slack app tokens & webhooks
            Regex::new(r"(?:\b|\\[nrt])whsec_(?:[A-Za-z0-9+/]|\\/){24,}={0,2}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])ya29\.[A-Za-z0-9_-]{20,}").unwrap(),
            Regex::new(r"(?:\b|\\[nrt])xapp-[0-9A-Za-z-]{24,}").unwrap(),
            Regex::new(r"https:(?:/|\\/){2}hooks\.slack\.com(?:/|\\/)(?:services|workflows|triggers)(?:(?:/|\\/)[A-Za-z0-9_-]+){3,}").unwrap(),
            // Azure Storage AccountKey
            Regex::new(r#"(?i)(?:\b|\\[nrt])AccountKey=(?P<val>(?:[A-Za-z0-9+/=]|\\/){40,})(?:\\*['"]|\\[nrt]|[\s,;&)}\]]|\z)"#).unwrap(),
            // Bearer tokens, also with Base64 `+/=` and JSON-escaped `\/`
            Regex::new(r#"(?i)(?:\b|\\[nrt])Bearer\s+(?P<val>(?:[a-zA-Z0-9_\-\.+/=]|\\/){25,})"#).unwrap(),
            Regex::new(r#"(?i)authorization(?:\\*['"])?[ \t]*[:=,]?[ \t]*(?:\\*['"`])?Basic[ \t]+(?P<basic>)(?P<val>[A-Za-z0-9+/=]{8,})(?:\\*['"]|\\[nrt]|[\s,;&)}\]]|\z)"#).unwrap(),
            // `.npmrc`: `//registry/:_authToken=...`. Only with `/:`, `_auth = ...` is ordinary code.
            Regex::new(r#"(?:\\?/:)_(?:authToken|auth|password)[ \t]*=[ \t]*(?:\\*['"])?(?P<val>(?:[A-Za-z0-9+/=_.~-]|\\/){8,})(?:\\*['"]|\\[nrt]|[\s,;&)}\]]|\z)"#).unwrap(),
            // Inside a string that is escaped once more, such as code in a notebook file or
            // in a JSON text: `password = \"...\"`
            Regex::new(
                r#"(?i)(?P<esc>\b|\\[nrt])(?:(?P<keep>(?:progress|(?:(?:next|prev|previous)[_-]?)?page|next|(?:next[_-]?)?(?:continuation|sync))[_-]?token(?:\\*['"])?\s*[:=])|(?P<key>(?:[a-z0-9]+[_-])*(?:api[_-]?key|secret[_-]?(?:access[_-]?)?key|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|session[_-]?token|pass[_-]?word|passwd)|(?:[a-z0-9]+[_-])+(?:secret|token))(?P<kq>(?:\\*['"])?\]?)(?P<ws1>\s*)(?P<sep>[:=])(?P<ws2>\s*)(?P<vq>\\+["'])(?P<val>(?:\\/|[^\s'"\\]){8,})(?P<vq2>(?:\\+["'])?))"#,
            ).unwrap(),
            // Generic Password/Secret assignments with quotes (`"..."` / `'...'`), allowing escaped chars inside.
            Regex::new(
                r#"(?i)(?P<esc>\b|\\[nrt])(?:(?P<keep>(?:progress|(?:(?:next|prev|previous)[_-]?)?page|next|(?:next[_-]?)?(?:continuation|sync))[_-]?token['"]?\s*[:=])|(?P<key>(?:[a-z0-9]+[_-])*(?:api[_-]?key|secret[_-]?(?:access[_-]?)?key|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|session[_-]?token|pass[_-]?word|passwd)|(?:[a-z0-9]+[_-])+(?:secret|token))(?P<kq>['"]?\]?)(?P<ws1>\s*)(?P<sep>[:=])(?P<ws2>\s*)(?P<vq>['"])(?P<val>(?:\\[^\s]|[^\s'"\\]){8,})(?P<vq2>['"]?))"#,
            ).unwrap(),
            // Unquoted generic Password/Secret assignments in env/config style.
            Regex::new(
                r#"(?i)(?P<esc>\b|\\[nrt])(?:(?P<keep>(?:progress|(?:(?:next|prev|previous)[_-]?)?page|next|(?:next[_-]?)?(?:continuation|sync))[_-]?token['"]?\s*[:=])|(?P<key>(?:[a-z0-9]+[_-])*(?:api[_-]?key|secret[_-]?(?:access[_-]?)?key|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|session[_-]?token|pass[_-]?word|passwd)|(?:[a-z0-9]+[_-])+(?:secret|token))(?P<kq>['"]?\]?)(?P<ws1>\s*)(?P<sep>[:=])(?P<ws2>\s*)(?P<val>(?:\\[^"'nrt\s]|[^\s'"\\]){8,}))"#,
            ).unwrap(),
            // `SMTP_PASS=...`, `DB_PWD=...`; upper case only, `render_pass` is ordinary code
            Regex::new(r#"(?:\b|\\[nrt])(?P<env>[A-Z0-9_]*_(?:PASS|PWD))=['"]?(?P<val>[^\s'"/][^\s'"]{5,})"#).unwrap(),
            // `PGPASSWORD=...`, `TOKEN=...`: the whole word in upper case and without blanks, as in a
            // shell. `token = nextToken` and `token=oauth2_token` are ordinary code.
            Regex::new(r#"(?:\b|\\[nrt])(?P<env>PGPASSWORD)=(?:\\*['"])?(?P<val>[^\s'"\\,;&)}\]]{6,})(?:\\*['"]|\\[nrt]|[\s,;&)}\]]|\z)"#).unwrap(),
            Regex::new(r#"(?:\b|\\[nrt])(?P<bare>TOKEN|SECRET)=(?:\\*['"])?(?P<val>[A-Za-z0-9+/=_.~!@#^*-]{6,})(?:\\*['"]|\\[nrt]|[\s,;&)}\]]|\z)"#).unwrap(),
            // Password in a connection string: scheme://user:password@host
            Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]*:(?:/|\\/){2}[^\s:/\\@'"]*:(?P<val>(?:\\/|[^\s/@'"\\]|\\[^nrt\s]){3,})@"#).unwrap(),
            // Mistral API keys: 32 alphanumeric characters without a prefix, gated by "mistral" context
            Regex::new(r"(?i)\bmistral[a-z0-9_.\-]{0,40}\b[^\n]{0,80}?(?P<val>\b[A-Za-z0-9]{32}\b)").unwrap(),
            // Cohere tokens without the co_ prefix: 40 alphanumerics, gated by "cohere" context
            Regex::new(r"(?i)\bcohere\b[^\n]{0,80}?(?P<val>\b[A-Za-z0-9]{40}\b)").unwrap(),
            // AWS secret access keys (40 chars), gated by "aws" or "secret" context so that the
            // check also works without the Base64 heuristic. The value stands alone after a
            // separator: `aws` also occurs by chance inside the Base64 text of an image, and in paths.
            Regex::new(r#"(?i)\b(?:(?P<aws>aws)|secret)[a-z0-9_.\-]{0,40}\b[^\n]{0,40}?[\s:="'`,;|(\[{<>*#“”„‘’«»：＝→](?P<val>(?:[A-Za-z0-9/+]|\\/){40})(?:[^A-Za-z0-9/+\\]|\\[^/]|\z)"#).unwrap(),
            // Base64-encoded secrets (standard alphabet), validated by character-class heuristic
            Regex::new(r"(?P<pre>^|[^A-Za-z0-9+/])(?P<b64>[A-Za-z0-9+/]{40,}={0,2})").unwrap(),
            // Base64url-encoded secrets (URL-safe alphabet), validated by character-class heuristic
            // Hyphen at end of negated class to avoid being interpreted as range operator
            Regex::new(r"(?P<pre>^|[^A-Za-z0-9_-])(?P<b64>[A-Za-z0-9_-]{40,})").unwrap(),
        ];

        let sensitive_keywords = &[
            "BEGIN",
            "PRIVATE KEY",
            "AKIA",
            "ASIA",
            "ABIA",
            "ACCA",
            "ghp_",
            "github_pat_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "sk-",
            "sk_",
            "rk_",
            "sk-ant-",
            "sk-proj-",
            "sk-svcacct-",
            "sk-admin-",
            "pplx-",
            "pa-",
            "al-",
            "co_",
            "cohere",
            "mistral",
            "AIza",
            "hf_",
            "gsk_",
            "AQ.",
            "glpat-",
            "gldt-",
            "glrt-",
            "glrtr-",
            "gloas-",
            "glptt-",
            "glcbt-",
            "gljsrt-",
            "glft-",
            "glimt-",
            "glagent-",
            "glwt-",
            "glsoat-",
            "glffct-",
            "glhcat-",
            "npm_",
            "pypi-",
            "whsec_",
            "ya29.",
            "xapp-",
            "hooks.slack.com",
            "AccountKey",
            "Bearer",
            "Basic ",
            "xoxb-",
            "xoxp-",
            "xoxa-",
            "xoxc-",
            "xoxd-",
            "xoxe-",
            "xoxr-",
            "xoxs-",
            "password",
            "passwords",
            "secret",
            "secrets",
            "aws",
            "api_key",
            "api-key",
            "apikey",
            "apikeys",
            "client_secret",
            "auth_token",
            "authtokens",
            "access_token",
            "session_token",
            "passwd",
            "pass_word",
            "pass-word",
            "private_key",
            "private-key",
            "privatekey",
            "token",
            "tokens",
            "auth",
            "authorization",
            "credential",
            "credentials",
            "keys",
            "_pass",
            "-pass",
            "_pwd",
            "-pwd",
            "://",
            ":\\/\\/",
        ];

        let keywords = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(sensitive_keywords)
            .unwrap();

        Self {
            patterns,
            keywords,
            escapes: Regex::new(r"\\+u00(0[9aAdD]|[2-46-7][0-9a-fA-F]|5[0-9abdefABDEF])").unwrap(),
            base64_heuristic: false,
        }
    }

    /// Enables the Base64 heuristic (`dlp_base64_heuristic = true` in `moat.toml`).
    pub fn with_base64_heuristic(mut self, enabled: bool) -> Self {
        self.base64_heuristic = enabled;
        self
    }

    /// Fast scan to check if text might contain secrets
    pub fn contains_potential_secret(&self, text: &str) -> bool {
        self.keywords.is_match(text)
            || (self.base64_heuristic && Self::might_contain_base64_secret(text))
    }

    /// Cheap pre-filter for the Base64 heuristic. Long runs of mixed-case
    /// alphanumerics are the only candidates worth running the regexes on.
    fn might_contain_base64_secret(text: &str) -> bool {
        if text.len() < 40 {
            return false;
        }
        let mut has_upper = false;
        let mut has_lower = false;
        let mut has_digit = false;
        for byte in text.bytes() {
            if byte.is_ascii_uppercase() {
                has_upper = true;
            } else if byte.is_ascii_lowercase() {
                has_lower = true;
            } else if byte.is_ascii_digit() {
                has_digit = true;
            }
            if has_upper && has_lower && has_digit {
                return true;
            }
        }
        false
    }

    /// Heuristic for Base64/Base64url blobs that look like encoded secrets.
    /// Requires enough length and mixed character classes, which keeps hashes,
    /// identifiers and prose out while still catching encoded credentials.
    fn is_likely_base64_secret(candidate: &str) -> bool {
        let trimmed = candidate.trim_end_matches('=');
        if trimmed.len() < 40 {
            return false;
        }
        let mut has_upper = false;
        let mut has_lower = false;
        let mut has_digit = false;
        for byte in trimmed.bytes() {
            if byte.is_ascii_uppercase() {
                has_upper = true;
            } else if byte.is_ascii_lowercase() {
                has_lower = true;
            } else if byte.is_ascii_digit() {
                has_digit = true;
            }
        }
        has_upper && has_lower && has_digit
    }

    /// Redacts sensitive matches in a raw text string without breaking formatting
    pub fn sanitize_text(&self, text: &str) -> (String, usize) {
        // A text, such as the content of a JSON file, can hold a secret with `\u` escapes. Blanks
        // and quotes end a password, so the first time they stay escaped.
        let ends_a_value = |b: u8| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'');
        let (first, a) = self.sanitize_escaped(text, |b| !ends_a_value(b));
        let (second, b) = self.sanitize_escaped(&first, |_| true);
        let (sanitized, c) = self.sanitize_written(&second, None);
        (sanitized, a + b + c)
    }

    /// Decodes the escapes that `wanted` names to find secrets, and replaces exactly these in the
    /// text. The other escapes stay as they are.
    fn sanitize_escaped(&self, text: &str, wanted: impl Fn(u8) -> bool) -> (String, usize) {
        let (mut decoded, mut written) = (String::new(), Written::default());
        let mut copied = 0;
        for caps in self.escapes.captures_iter(text) {
            let whole = caps.get(0).expect("group 0 is the match");
            let Some(byte) = u8::from_str_radix(&caps[1], 16).ok().filter(|b| wanted(*b)) else {
                continue;
            };
            decoded.push_str(&text[copied..whole.start()]);
            written.at.extend(offsets(copied..whole.start() + 1));
            decoded.push(char::from(byte));
            copied = whole.end();
        }
        if copied == 0 {
            return (text.to_string(), 0);
        }
        decoded.push_str(&text[copied..]);
        if !self.contains_potential_secret(&decoded) {
            return (text.to_string(), 0);
        }
        written.at.extend(offsets(copied..text.len() + 1));
        written.text = text.to_string();
        let count = self.sanitize_written(&decoded, Some(&mut written)).1;
        (written.text, count)
    }

    /// [`Self::sanitize_text`] for the text exactly as it is written. `written` is the same text
    /// with its escapes and gets the same replacements.
    fn sanitize_written(&self, text: &str, mut written: Option<&mut Written>) -> (String, usize) {
        if !self.contains_potential_secret(text) {
            return (text.to_string(), 0);
        }

        let mut sanitized = text.to_string();
        let mut redaction_count = 0;

        for pattern in &self.patterns {
            if !self.base64_heuristic && pattern.capture_names().flatten().any(|n| n == "b64") {
                continue;
            }
            let replaced = replace_up_to_value(
                pattern,
                &sanitized,
                written.as_deref_mut(),
                |caps: &regex::Captures| {
                    if caps.name("keep").is_some() {
                        return caps[0].to_string();
                    }
                    if caps.name("val").is_some_and(|val| is_masked(val.as_str())) {
                        return caps[0].to_string();
                    }
                    if let (Some(key), Some(sep)) = (caps.name("key"), caps.name("sep")) {
                        // `password: Optional[str]` and `api_key = os.environ[...]` are code, not secrets.
                        // Without quotes, `if password:` or a YAML key do not mean the next line, and
                        // `os.environ["API_TOKEN"] = read_token()` is code.
                        let next_line = sep.as_str() == ":" && caps["ws2"].contains('\n');
                        let is_index = caps["kq"].ends_with(']');
                        if caps
                            .name("vq")
                            .is_none_or(|quote| quote.as_str().is_empty())
                            && (next_line
                                || is_index
                                || is_code_expression(key.as_str(), &caps["val"]))
                        {
                            return caps[0].to_string();
                        }
                        // Keep the name, quotes and spacing, so that `"KEY": "value"` stays readable.
                        redaction_count += 1;
                        let part = |name: &str| caps.name(name).map_or("", |m| m.as_str());
                        format!(
                            "{}{}{}{}{}{}{}[MCP-MOAT-REDACTED-SECRET]{}",
                            part("esc"),
                            key.as_str(),
                            part("kq"),
                            part("ws1"),
                            sep.as_str(),
                            part("ws2"),
                            part("vq"),
                            part("vq2"),
                        )
                    } else if let Some(b64) = caps.name("b64") {
                        if self.base64_heuristic && Self::is_likely_base64_secret(b64.as_str()) {
                            redaction_count += 1;
                            format!(
                                "{}[MCP-MOAT-REDACTED-SECRET]",
                                caps.name("pre").map_or("", |m| m.as_str())
                            )
                        } else {
                            caps.get(0).map_or("", |m| m.as_str()).to_string()
                        }
                    } else if let Some(val) = caps.name("val") {
                        // `{password}` in a format string or `${DB_PASS}` in a shell script
                        let is_code = match caps.name("env") {
                            Some(name) => is_code_expression(name.as_str(), val.as_str()),
                            None => is_placeholder(val.as_str()),
                        };
                        // A git commit next to `aws`, such as a pinned version, is no key.
                        let is_commit = caps.name("aws").is_some()
                            && val.as_str().bytes().all(|b| b.is_ascii_hexdigit())
                            && !caps[0].to_ascii_lowercase().contains("secret");
                        // `Authorization: Basic authentication` is text.
                        let is_word = caps.name("basic").is_some()
                            && val.as_str()[1..].bytes().all(|b| b.is_ascii_lowercase());
                        // `TOKEN=your_token` and `SECRET=settings.secret` are labels, not secrets,
                        // unless they look like a long mixed-case alpha secret (`CorrectHorse...`).
                        let v = val.as_str();
                        let is_mixed_alpha_secret = v.len() >= 16
                            && !v.contains(['.', '_'])
                            && v.bytes().any(|b| b.is_ascii_uppercase())
                            && v.bytes().any(|b| b.is_ascii_lowercase())
                            && v.bytes().all(|b| b.is_ascii_alphabetic());
                        let is_label = caps.name("bare").is_some()
                            && !v.bytes().any(|b| b.is_ascii_digit())
                            && !is_mixed_alpha_secret;
                        if is_code || is_commit || is_word || is_label {
                            return caps[0].to_string();
                        }
                        // Context-gated patterns (e.g. Mistral) only replace the value span.
                        redaction_count += 1;
                        let whole = caps.get(0).unwrap();
                        let start = val.start() - whole.start();
                        let end = val.end() - whole.start();
                        let text = whole.as_str();
                        format!(
                            "{}[MCP-MOAT-REDACTED-SECRET]{}",
                            &text[..start],
                            &text[end..]
                        )
                    } else if caps
                        .name("mixed")
                        .is_some_and(|key| !is_mixed(&key.as_str()[3..]))
                        || (caps[0].contains('-')
                            && (is_slug(&caps[0]) || is_benign_al_slug(&caps[0])))
                    {
                        caps[0].to_string()
                    } else {
                        redaction_count += 1;
                        "[MCP-MOAT-REDACTED-SECRET]".to_string()
                    }
                },
            );
            if let std::borrow::Cow::Owned(s) = replaced {
                sanitized = s;
            }
        }

        (sanitized, redaction_count)
    }

    /// Recursively redacts strings inside a JSON value (AST-DLP)
    pub fn sanitize_json_value(&self, val: &mut Value) -> usize {
        match val {
            Value::String(s) => {
                let (redacted, count) = self.sanitize_text(s);
                if count > 0 {
                    *s = redacted;
                }
                count
            }
            Value::Array(arr) => {
                let mut total = 0;
                for item in arr {
                    total += self.sanitize_json_value(item);
                }
                total
            }
            Value::Object(map) => {
                let mut total = 0;
                let mut renames = Vec::new();
                for (k, v) in map.iter_mut() {
                    let k_norm = k.to_lowercase().replace(['_', '-'], "");
                    let is_secret_key = matches!(
                        k_norm.as_str(),
                        "password"
                            | "passwords"
                            | "passwd"
                            | "apikey"
                            | "apikeys"
                            | "secretkey"
                            | "secretkeys"
                            | "clientsecret"
                            | "clientsecrets"
                            | "authtoken"
                            | "authtokens"
                            | "accesstoken"
                            | "accesstokens"
                            | "sessiontoken"
                            | "sessiontokens"
                            | "privatekey"
                            | "privatekeys"
                            | "secret"
                            | "secrets"
                            | "token"
                            | "tokens"
                            | "bearer"
                            | "auth"
                            | "authorization"
                            | "credential"
                            | "credentials"
                    ) || k_norm.ends_with("password")
                        || k_norm.ends_with("passwords")
                        || k_norm.ends_with("passwd")
                        || k_norm.ends_with("secret")
                        || k_norm.ends_with("secrets")
                        || k_norm.ends_with("apikey")
                        || k_norm.ends_with("apikeys")
                        || k_norm.ends_with("authtoken")
                        || k_norm.ends_with("authtokens")
                        || k_norm.ends_with("token")
                        || k_norm.ends_with("tokens")
                        || k_norm.ends_with("credential")
                        || k_norm.ends_with("credentials")
                        || k_norm.ends_with("authorization")
                        || k_norm.starts_with("secret")
                        || k_norm.starts_with("apikey")
                        || k_norm.starts_with("credential");

                    // The value of a correlation id still goes through the pattern checks below.
                    let is_explicit_secret_tokens = k_norm == "tokens"
                        || [
                            "authtokens",
                            "accesstokens",
                            "sessiontokens",
                            "apitokens",
                            "refreshtokens",
                            "bearertokens",
                            "secrettokens",
                        ]
                        .iter()
                        .any(|s| k_norm.ends_with(s));
                    let is_count = k_norm.ends_with("tokens")
                        && !is_explicit_secret_tokens
                        && v.as_str().is_some_and(|s| {
                            s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit())
                        });
                    if is_secret_key && !is_correlation_id(&k_norm) && !is_count {
                        total += redact_secret_strings(v);
                    }

                    total += self.sanitize_json_value(v);
                    let (redacted_k, k_count) = self.sanitize_text(k);
                    if k_count > 0 {
                        renames.push((k.clone(), redacted_k));
                        total += k_count;
                    }
                }
                let mut suffixes = std::collections::HashMap::<String, usize>::new();
                for (old_k, new_k) in renames {
                    if let Some(val) = map.remove(&old_k) {
                        let mut target_key = new_k.clone();
                        // Counted on per name: thousands of masked keys can have the same one.
                        let suffix = suffixes.entry(new_k.clone()).or_insert(2);
                        while map.contains_key(&target_key) {
                            target_key = format!("{new_k}_{suffix}");
                            *suffix += 1;
                        }
                        map.insert(target_key, val);
                    }
                }
                total
            }
            _ => 0,
        }
    }

    /// Parses line as JSON-RPC AST if possible to avoid breaking JSON framing and defeat Unicode escapes
    pub fn sanitize_line(&self, line: &str) -> (String, usize) {
        let line = &*crate::protocol::repair_surrogates(line);
        // Fast-path pre-filter: skip AST parsing if nothing could possibly match.
        if !self.keywords.is_match(line)
            && !line.contains(r"\u")
            && !line.contains(r"\/")
            && !(self.base64_heuristic && Self::might_contain_base64_secret(line))
        {
            return (line.to_string(), 0);
        }

        let has_dups = crate::protocol::has_duplicate_json_keys(line);
        if let Ok(mut val) = serde_json::from_str::<Value>(line) {
            let count = self.sanitize_json_value(&mut val);
            if count > 0 || has_dups {
                if let Ok(serialized) = serde_json::to_string(&val) {
                    let effective = if has_dups && count == 0 {
                        self.sanitize_text(line).1
                    } else {
                        count
                    };
                    return (serialized, effective);
                }
                return self.sanitize_text(line);
            }
            return (line.to_string(), count);
        }

        // Fallback for non-JSON lines (e.g. raw stderr output)
        self.sanitize_text(line)
    }
}

/// Recursively masks non-empty strings inside arrays beneath a secret-bearing JSON key.
fn redact_secret_strings(v: &mut Value) -> usize {
    match v {
        Value::String(s) if !s.is_empty() && s != PLACEHOLDER => {
            *s = PLACEHOLDER.to_string();
            1
        }
        Value::Array(arr) => arr.iter_mut().map(redact_secret_strings).sum(),
        _ => 0,
    }
}

/// `AQ.createAsyncQueueWithConfiguration` is code. A key has digits, capital and small letters.
fn is_mixed(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_digit())
        && text.bytes().any(|b| b.is_ascii_uppercase())
        && text.bytes().any(|b| b.is_ascii_lowercase())
}

/// Only lower-case words with hyphens, such as the CSS class `sk-toggleable__label-arrow` or the end
/// of a web address (`al-quran-...`). A random key has digits or capital letters.
fn is_slug(text: &str) -> bool {
    text.trim_start_matches('\\')
        .bytes()
        .all(|b| b.is_ascii_lowercase() || matches!(b, b'-' | b'_'))
}

/// True if `value` is the placeholder and nothing else. Text behind it can be a part of the secret.
/// Some patterns end a value before `]`.
fn is_masked(value: &str) -> bool {
    value == PLACEHOLDER || value == PLACEHOLDER.trim_end_matches(']')
}

/// Like `replace_all`, but goes on right behind the `val` of a match. What ends a value, such as a
/// written `\n`, can also be the start of the next secret.
fn replace_up_to_value<'a>(
    pattern: &Regex,
    text: &'a str,
    mut written: Option<&mut Written>,
    mut replace: impl FnMut(&regex::Captures) -> String,
) -> std::borrow::Cow<'a, str> {
    let mut out = String::new();
    let (mut copied, mut at) = (0, 0);
    let mut edits = Vec::new();
    while let Some(caps) = pattern.captures_at(text, at) {
        let whole = caps.get(0).expect("group 0 is the match");
        let end = caps.name("val").map_or(whole.end(), |val| val.end());
        let new = replace(&caps);
        out.push_str(&text[copied..whole.start()]);
        // Every replacement keeps what follows the value.
        let new = &new[..new.len() - (whole.end() - end)];
        out.push_str(new);
        if written.is_some() && new != &text[whole.start()..end] {
            edits.push((whole.start()..end, new.to_string()));
        }
        copied = end;
        at = end;
        if whole.is_empty() {
            break;
        }
    }
    if copied == 0 {
        return text.into();
    }
    out.push_str(&text[copied..]);
    if let Some(written) = written.as_mut().filter(|_| !edits.is_empty()) {
        written.apply(text, &edits);
    }
    out.into()
}

/// A text with `\u` escapes, and where each byte of the decoded text begins in it. A message has at
/// most 16 MB, so four bytes are enough.
#[derive(Default)]
struct Written {
    text: String,
    at: Vec<u32>,
}

fn offsets(range: std::ops::Range<usize>) -> impl Iterator<Item = u32> {
    range.map(|at| at as u32)
}

impl Written {
    /// Makes the replacements of the decoded text here too. What a replacement keeps around the
    /// placeholder, such as the name of a password, stays as it is written.
    fn apply(&mut self, decoded: &str, edits: &[(std::ops::Range<usize>, String)]) {
        let mut out = Written::default();
        let mut copied = 0;
        for (range, new) in edits {
            let old = &decoded[range.clone()];
            let (start, end) = new
                .match_indices(PLACEHOLDER)
                .map(|(at, _)| (at, new.len() - at - PLACEHOLDER.len()))
                .find(|(start, end)| {
                    start + end <= old.len()
                        && old.starts_with(&new[..*start])
                        && old.ends_with(&new[new.len() - end..])
                })
                .unwrap_or((0, 0));
            out.copy(self, copied..range.start + start);
            let middle = &new[start..new.len() - end];
            out.at
                .extend(offsets(out.text.len()..out.text.len() + middle.len()));
            out.text.push_str(middle);
            copied = range.end - end;
        }
        out.copy(self, copied..decoded.len());
        out.at.push(out.text.len() as u32);
        *self = out;
    }

    fn copy(&mut self, from: &Written, range: std::ops::Range<usize>) {
        let (start, end) = (from.at[range.start], from.at[range.end]);
        let shift = self.text.len() as u32;
        self.at
            .extend(from.at[range].iter().map(|at| at - start + shift));
        self.text.push_str(&from.text[start as usize..end as usize]);
    }
}

/// Long English/CSS/URL identifiers containing `al-` without digits (e.g.
/// `al-Mansur-biography-and-context-part-two`) are not Voyage Atlas keys.
fn is_benign_al_slug(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\\');
    trimmed.starts_with("al-")
        && !trimmed.bytes().any(|b| b.is_ascii_digit())
        && trimmed.split('-').count() >= 4
}

/// `{user}`, `${DB_PASS}`, `{$pass}`, `#{pw}`, `<password>`, `$DB_PASS` or `$db_pass` in a connection
/// string. `$uperSecretPass` in mixed case can be a real password.
fn is_placeholder(value: &str) -> bool {
    if let Some(name) = value
        .trim_start_matches(['$', '#'])
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .or_else(|| {
            value
                .strip_prefix('<')
                .and_then(|rest| rest.strip_suffix('>'))
        })
    {
        let name = name.trim_start_matches('$');
        return !name.is_empty()
            && name
                .bytes()
                .all(|b| is_name_byte(b) || matches!(b, b'.' | b'-'));
    }
    if let Some(name) = value.strip_prefix('$') {
        let in_case = |is_letter: fn(&u8) -> bool| {
            name.bytes()
                .all(|b| is_letter(&b) || b.is_ascii_digit() || b == b'_')
        };
        return !name.is_empty()
            && (in_case(u8::is_ascii_uppercase) || in_case(u8::is_ascii_lowercase));
    }
    false
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

/// `progressToken` of MCP and the paging tokens of web APIs are correlation ids, not credentials.
/// Masking them breaks progress tracking and the request for the next page. `key` is in lower case
/// without `_` and `-`.
fn is_correlation_id(key: &str) -> bool {
    matches!(
        key,
        "progresstoken"
            | "pagetoken"
            | "nextpagetoken"
            | "prevpagetoken"
            | "previouspagetoken"
            | "nexttoken"
            | "continuationtoken"
            | "nextcontinuationtoken"
            | "synctoken"
            | "nextsynctoken"
    )
}

fn is_shell_expansion(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("${") {
        if let Some((inner, after)) = rest.split_once('}') {
            return !inner.is_empty()
                && (after.is_empty() || after.starts_with('/') || after == "}");
        }
        // Space-truncated POSIX parameter expansion like `${1:?need password}` -> `${1:?need`.
        let name_end = rest
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
            .unwrap_or(rest.len());
        return name_end > 0 && rest[name_end..].starts_with(":?");
    }
    if let Some(rest) = value.strip_prefix("$(") {
        if let Some((inner, after)) = rest.split_once(')') {
            return !inner.is_empty() && (after.is_empty() || after.starts_with('/'));
        }
    }
    false
}

/// An unquoted value that is code and not a secret: the name itself (`password=password`), a type
/// (`Optional[str]`, `SecretStr`), a shell expansion (`${X}`), a call (`getpass(prompt)`), a lookup
/// (`os.environ["X"]`, which ends at the quote) or an attribute such as `settings.API_KEY`. In
/// doubt it is a secret.
fn is_code_expression(key: &str, value: &str) -> bool {
    let value = value.trim_end_matches([',', ';', ':']);
    let word = value.trim_end_matches(')');
    if word.eq_ignore_ascii_case(key)
        || ["SecretStr", "undefined", "Optional", "Required", "string"].contains(&word)
        || is_shell_expansion(value)
    {
        return true;
    }
    let end = value
        .bytes()
        .position(|b| !(is_name_byte(b) || b == b'.'))
        .unwrap_or(value.len());
    let (name, rest) = value.split_at(end);
    if name.is_empty() {
        return false;
    }
    if rest.bytes().all(|b| b == b')') {
        // `settings.API_KEY`, `self.password`
        let lower = name.to_ascii_lowercase();
        // `req.body.password`: an attribute that is called like a secret
        if let Some((object, attribute)) = lower.rsplit_once('.') {
            let attribute = attribute.replace('_', "");
            let names = [
                "password",
                "passwd",
                "secret",
                "token",
                "apikey",
                "secretkey",
                "accesskey",
            ];
            if !object.is_empty() && names.contains(&attribute.as_str()) {
                return true;
            }
        }
        return [
            "process.env.",
            "import.meta.env.",
            "os.environ.",
            "settings.",
            "config.",
            "self.",
            "this.",
        ]
        .iter()
        .filter_map(|object| lower.strip_prefix(object))
        .any(|attribute| {
            ["pass", "pwd", "secret", "token", "key", "credential"]
                .iter()
                .any(|word| attribute.contains(word))
        });
    }
    // `name[` or `name(` directly before a quote, or brackets with only names in them.
    // `rest` can start with a character of several bytes: `password=müller99`.
    let inner = rest.get(1..).unwrap_or_default();
    matches!(rest.as_bytes()[0], b'[' | b'(')
        && inner
            .bytes()
            .all(|b| is_name_byte(b) || matches!(b, b'.' | b',' | b'[' | b']' | b'(' | b')'))
        && (inner.is_empty() || inner.ends_with([']', ')']))
}

impl Default for DlpEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn secrets_cut_off_or_behind_an_escape_are_masked() {
        let dlp = DlpEngine::new();
        let body = "MIIEowIBAAKCAQEAqIjP5x1cbnKW\nv+Bi+tWVW5lpEGc3jYrTb017bXUm\n";
        let begin = "-----BEGIN RSA PRIVATE KEY-----\n";
        let end = "-----END RSA PRIVATE KEY-----";
        let token = format!("ghp_{}", "a1B2".repeat(9));
        for (text, secret) in [
            (format!("{begin}{body}"), "MIIE"),
            (format!("{body}{end}"), "v+Bi"),
            (format!(r"x\n{token}"), "ghp_"),
            (r"x\nDB_PASSWORD=hunter2hunter2".to_string(), "hunter2"),
            ("postgres://app:S3cretPw99@db/x".to_string(), "S3cretPw99"),
            ("SMTP_PASS=S3cretPw99".to_string(), "S3cretPw99"),
            ("DB_PASSWORD=hunter(2secretXYZ99".to_string(), "hunter"),
            ("DB_PASSWORD=Tr[ub4dor&3xyz".to_string(), "ub4dor"),
            ("API_KEY=self.S3cr3tValue99".to_string(), "S3cr3t"),
            ("DB_PASSWORD=$ecretPasswordX".to_string(), "ecret"),
            ("DB_PASSWORD={Sup3rSecret}".to_string(), "Sup3r"),
            ("DB_PASSWORD=<Sup3rSecret>".to_string(), "Sup3r"),
            ("DB_PASSWORD=hunter(two)secret".to_string(), "hunter"),
            ("DB_PASSWORD=config.hunterhunter".to_string(), "hunter"),
            ("PASSWORD=.password".to_string(), "=.password"),
            (format!("sk-{}", "aBcDeFgH".repeat(4)), "aBcD"),
        ] {
            let (masked, count) = dlp.sanitize_text(&text);
            assert!(count > 0 && !masked.contains(secret), "{text} -> {masked}");
        }
    }

    #[test]
    fn half_an_emoji_does_not_stop_the_masking() {
        let line = r#"{"text":"{\"password\": \"hunter2hunter2\"} \ud83d"}"#;
        let (masked, count) = DlpEngine::new().sanitize_line(line);
        assert!(count == 1 && !masked.contains("hunter2"), "{masked}");
        assert!(serde_json::from_str::<serde_json::Value>(&masked).is_ok());
    }

    #[test]
    fn a_password_in_escaped_quotes_is_masked() {
        for text in [
            r#""source": ["password = \"hunter2hunter2\"\n"]"#,
            r#"{\"password\": \"hunter2hunter2\", \"a\": 1}"#,
            r#"os.environ[\"DB_PASSWORD\"] = \"hunter2hunter2\"\n"#,
            r#"os.environ["DB_PASSWORD"] = "hunter2hunter2""#,
        ] {
            let (masked, count) = DlpEngine::new().sanitize_text(text);
            assert_eq!(count, 1, "{masked}");
            assert_eq!(
                masked,
                text.replace("hunter2hunter2", "[MCP-MOAT-REDACTED-SECRET]")
            );
        }
    }

    #[test]
    fn code_that_only_names_a_secret_is_kept() {
        let dlp = DlpEngine::new();
        for text in [
            "password: Optional[str] = None",
            "api_key = os.environ[KEY]",
            "password = getpass(prompt)",
            "const token = 1; api_key: process.env.API_KEY",
            "https://example.org:8080/a@b",
            "f\"postgres://{user}:{password}@{host}/db\"",
            "DATABASE_URL=postgres://app:${DB_PASS}@db/x",
            "render_pass: VulkanRenderPass",
            "connect(user=user, password=password, x=1)",
            "Client(api_key=api_key)",
            "api_key = settings.OPENAI_KEY",
            "password: SecretStr",
            "MAX_PASS=calculate_passes()",
            "NUM_PASS=self.passes",
            "OLD_PWD=$(pwd)/x",
            "DB_PASS=\"${1:?need password}\"",
            "x://u:#{pw}@h",
            "password = data[\"password\"]",
            "login(email: string, password: string): Promise<void> {",
            "const password = req.body.password;",
            "if password:\n    connection.login(self.user, password)",
            "github-token:\n    description: 'x'",
            "os.environ[\"DB_PASSWORD\"] = password_from_vault",
            "<div class=\"sk-toggleable__label-arrow\">",
            "https://a.test/al-quran-al-kareem-complete-translation-and-commentary",
            "if k.startswith(\"-----BEGIN PRIVATE KEY-----\"):\n    ok()\n\ndef other():\n    return 1\n",
        ] {
            assert_eq!(dlp.sanitize_text(text), (text.to_string(), 0));
        }
    }

    #[test]
    fn more_forms_of_passwords_and_tokens_are_masked() {
        let engine = DlpEngine::new();
        for (text, expected) in [
            (
                "//npm.a.test/:_authToken=hunter22",
                "//npm.a.test/:_authToken=[MCP-MOAT-REDACTED-SECRET]",
            ),
            (
                "PGPASSWORD=hunter22 psql",
                "PGPASSWORD=[MCP-MOAT-REDACTED-SECRET] psql",
            ),
            ("TOKEN='hunter22'", "TOKEN='[MCP-MOAT-REDACTED-SECRET]'"),
            (
                "ENV TOKEN=hunter22\\nUSER app",
                "ENV TOKEN=[MCP-MOAT-REDACTED-SECRET]\\nUSER app",
            ),
        ] {
            assert_eq!(
                engine.sanitize_text(text),
                (expected.to_string(), 1),
                "{text}"
            );
        }
        for text in [
            "PAGE_TOKEN=hunter22",
            "TOKEN=$(cat token.txt)",
            "TOKEN=<your-token>",
            "TOKEN=your_token_here",
            "TOKEN=%GITHUB_TOKEN%",
            "TOKEN=sys.argv[1]",
            "SECRET=crypto.randomBytes(32)",
            "//registry.npmjs.org/:_authToken=${{secrets.NPM_TOKEN}}",
            "write(`//registry.npmjs.org/:_authToken=${NPM_TOKEN}`)",
            "final FirebaseAuth _auth = FirebaseAuth.instance;",
            "DB_PASSWORD=\"`cat /run/x`\"",
            "\"changePassword\": \"/api/v1/users/password\"",
        ] {
            assert_eq!(engine.sanitize_text(text).1, 0, "{text}");
        }
        let (text, _) = engine.sanitize_text("TOKEN=abc123,password=\"hunter2hunter2\"");
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn passwords_with_umlauts_are_masked() {
        let dlp = DlpEngine::new();
        for value in [
            "müller99!",
            "hunterü123",
            "ünlockme99",
            "пароль12345",
            "密码密码密码密码",
        ] {
            for text in [format!("password={value}"), format!("DB_PASSWORD: {value}")] {
                let (masked, count) = dlp.sanitize_text(&text);
                assert!(count == 1 && !masked.contains(value), "{masked}");
            }
        }
    }

    #[test]
    fn paging_tokens_and_counts_are_not_secrets() {
        let dlp = DlpEngine::new();
        let page = json!({"nextPageToken": "CAUQAA-long-page-token", "total_tokens": "1532", "keys": ["id", "name"]});
        let mut value = page.clone();
        dlp.sanitize_json_value(&mut value);
        assert_eq!(value, page);
        let text = r#""next_page_token": "CAUQAA-long-page-token""#;
        assert_eq!(dlp.sanitize_text(text).0, text);
        for (text, secret) in [
            (
                "https://a.test/?page_token=abcdefgh1&access_token=hunter2hunter2",
                "hunter2hunter2",
            ),
            (
                "next_token=abc12345,password=hunter2hunter2",
                "hunter2hunter2",
            ),
            ("FB_PAGE_TOKEN=hunter2hunter2", "hunter2hunter2"),
        ] {
            assert!(!dlp.sanitize_text(text).0.contains(secret), "{text}");
        }
        // Many of them in one line: no recursion, no quadratic time.
        let many = "page_token=a&".repeat(50_000);
        assert_eq!(dlp.sanitize_text(&many).0, many);
        // a real secret format is still masked, and so are lists of tokens
        let mut leaked =
            json!({"nextPageToken": format!("ghp_{}", "a1B2".repeat(9)), "tokens": ["abcd1234"]});
        dlp.sanitize_json_value(&mut leaked);
        assert_eq!(leaked["nextPageToken"], "[MCP-MOAT-REDACTED-SECRET]");
        assert_eq!(leaked["tokens"][0], "[MCP-MOAT-REDACTED-SECRET]");
    }

    #[test]
    fn progress_tokens_are_correlation_ids_not_secrets() {
        let dlp = DlpEngine::new();
        let mut note = json!({"jsonrpc": "2.0", "method": "notifications/progress",
            "params": {"progressToken": "progress-test-1", "progress": 50, "total": 100}});
        assert_eq!(dlp.sanitize_json_value(&mut note), 0);
        assert_eq!(note["params"]["progressToken"], "progress-test-1");

        let mut request_meta =
            json!({"_meta": {"progressToken": 7, "access_token": "abcd1234efgh"}});
        dlp.sanitize_json_value(&mut request_meta);
        assert_eq!(request_meta["_meta"]["progressToken"], 7);
        assert_eq!(
            request_meta["_meta"]["access_token"],
            "[MCP-MOAT-REDACTED-SECRET]"
        );

        // a real secret format inside the token value is still masked
        let mut leaked = json!({"progressToken": "ghp_0123456789abcdefghijklmnopqrstuvwxyz"});
        assert_eq!(dlp.sanitize_json_value(&mut leaked), 1);
        assert_eq!(leaked["progressToken"], "[MCP-MOAT-REDACTED-SECRET]");
    }

    use super::*;

    #[test]
    fn test_dlp_secret_masking() {
        let dlp = DlpEngine::new();
        let input = "DATABASE_URL=postgres://user:password12345@localhost/db\nAPI_KEY=sk-1234567890abcdef1234567890abcdef";
        let (output, count) = dlp.sanitize_text(input);
        assert!(count >= 1);
        assert!(!output.contains("sk-1234567890abcdef1234567890abcdef"));
        assert!(output.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_pkcs8_private_key_no_panic() {
        let dlp = DlpEngine::new();
        let line = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----"}]}}"#;
        let (out, count) = dlp.sanitize_line(line);
        assert!(count >= 1);
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_json_framing_preserved() {
        let dlp = DlpEngine::new();
        let line = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"password=hunter2secret"}]}}"#;
        let (out, count) = dlp.sanitize_line(line);
        assert!(count > 0);
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("Must remain valid JSON");
        assert!(parsed.to_string().contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_unicode_escaped_secret_masked() {
        let dlp = DlpEngine::new();
        let line = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"\u0073\u006b-1234567890abcdef1234567890abcdef"}]}}"#;
        let (out, count) = dlp.sanitize_line(line);
        assert!(count > 0);
        assert!(!out.contains("sk-1234567890abcdef"));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_google_anthropic_huggingface() {
        let dlp = DlpEngine::new();
        let g_tok = ["AIza", "SyD12345678901234567890123456789012"].concat();
        let ant_tok = ["sk-ant-api03", "1234567890abcdef1234567890abcdef"].join("-");
        let hf_tok = ["hf", "AbcDefGhIjKlMnOpQrStUvWxYz12345678"].join("_");
        let sample = format!("google: {g_tok}, anthropic: {ant_tok}, hf: {hf_tok}");
        let (out, count) = dlp.sanitize_text(&sample);
        assert_eq!(count, 3);
        assert!(!out.contains(&g_tok));
        assert!(!out.contains(&ant_tok));
        assert!(!out.contains(&hf_tok));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_gitlab_npm_pypi_bearer() {
        let dlp = DlpEngine::new();
        let gl_tok = ["glpat", "1234567890abcdefghij"].join("-");
        let npm_tok = ["npm", "1234567890abcdef1234567890abcdef"].join("_");
        let pypi_tok = [
            "pypi",
            "AgEIcHlwaS5vcmc",
            "12345678901234567890123456789012345678901234567890",
        ]
        .join("-");
        let jwt_frag = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "e30",
            "t-IDcSemACt8x4iTMCda8Yhe3iZaWbvV5XKSTbuAn0M",
        ]
        .join(".");
        let sample =
            format!("gl: {gl_tok}, npm: {npm_tok}, pypi: {pypi_tok}, auth: Bearer {jwt_frag}");
        let (out, count) = dlp.sanitize_text(&sample);
        assert_eq!(count, 4);
        assert!(!out.contains(&gl_tok));
        assert!(!out.contains(&npm_tok));
        assert!(!out.contains(&pypi_tok));
        assert!(!out.contains(&jwt_frag));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_stripe_and_github_oauth() {
        let dlp = DlpEngine::new();
        let stripe_tok = ["sk", "live", "51AbcDefGhIjKlMnOpQrStUvWxYz12345"].join("_");
        let rk_tok = ["rk", "test", "51AbcDefGhIjKlMnOpQrStUvWxYz12345"].join("_");
        let gho_tok = ["gho", "1234567890abcdef1234567890abcdef1234"].join("_");
        let sample = format!("stripe: {stripe_tok}, restricted: {rk_tok}, gho: {gho_tok}");
        let (out, count) = dlp.sanitize_text(&sample);
        assert_eq!(count, 3);
        assert!(!out.contains(&stripe_tok));
        assert!(!out.contains(&rk_tok));
        assert!(!out.contains(&gho_tok));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_openai_project_svcacct_admin() {
        let dlp = DlpEngine::new();
        let proj_tok = ["sk", "proj", "AbCdEf0123456789AbCdEf0123456789"].join("-");
        let admin_tok = ["sk", "admin", "AbCdEf0123456789AbCdEf0123456789"].join("-");
        let svc_tok = ["sk", "svcacct", "AbCdEf0123456789AbCdEf0123456789"].join("-");
        let sample = format!("proj={proj_tok} admin={admin_tok} svc={svc_tok}");
        let (out, count) = dlp.sanitize_text(&sample);
        assert!(count >= 3);
        assert!(!out.contains("sk-proj-AbCdEf"));
        assert!(!out.contains("sk-admin-AbCdEf"));
        assert!(!out.contains("sk-svcacct-AbCdEf"));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_deepseek_and_perplexity() {
        let dlp = DlpEngine::new();
        let ds_tok = ["sk", "0123456789abcdef0123456789abcdef"].join("-");
        let pplx_tok = ["pplx", "AbCdEf0123456789AbCdEf0123456789"].join("-");
        let sample = format!("deepseek={ds_tok} perplexity={pplx_tok}");
        let (out, count) = dlp.sanitize_text(&sample);
        assert!(count >= 2);
        assert!(!out.contains(&ds_tok));
        assert!(!out.contains(&pplx_tok));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_aws_session_token() {
        let dlp = DlpEngine::new();
        let sts_tok = ["ASIA", "IOSFODNN7EXAMPLE"].concat();
        let payload = format!("aws_session_token: {sts_tok}");
        let (out, count) = dlp.sanitize_text(&payload);
        assert!(count >= 1);
        assert!(!out.contains(&sts_tok));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn aws_context_does_not_break_images_and_paths() {
        let dlp = DlpEngine::new();
        // "/aws+" and "+secret/" as they occur by chance in the Base64 text of an image
        let run = "Zm9vYmFyMTIzNDU2Nzg5MEFCQ0RFRkdISUpLTE1O"; // 40 characters
        for text in [
            format!("/9j/4AAQ+aws+{run}/{run}+{run}=="),
            format!("/9j/4AAQ/Secret/x+{run}+{run}"),
            format!("node_modules/@aws-sdk/{run}/index.js"),
            format!("node_modules/@aws-sdk/client-{run}.d.ts"),
            "aws-sdk-go pinned to 3f786850e387550fdab836ed7e6dc881de23001b".to_string(),
        ] {
            assert_eq!(dlp.sanitize_text(&text), (text.clone(), 0));
        }
        // every usual way to write the key, also one with `/` or `+` at its ends
        for key in [
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "/JalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKE+",
        ] {
            for text in [
                format!("aws_secret_access_key = {key}\nregion = eu"),
                format!("AWS_SECRET_ACCESS_KEY={key}"),
                format!("{{\"SecretAccessKey\": \"{key}\"}}"),
                format!("{{\\\"SecretAccessKey\\\":\\\"{key}\\\"}}"),
                format!("aws secret: `{key}`"),
                format!("| aws secret | {key} |"),
                format!("<secret>{key}</secret>"),
                format!("https://x.test/?aws_secret={key}&a=1"),
                format!("export AWS_SECRET='{key}'"),
                format!("aws secret **{key}**"),
                format!("aws secret “{key}”"),
                format!("aws key: {key}"),
            ] {
                let (out, count) = dlp.sanitize_text(&text);
                assert!(count >= 1 && !out.contains(&key[4..36]), "{text}: {out}");
            }
        }
    }

    #[test]
    fn test_dlp_aws_secret_access_key_heuristic() {
        let dlp = DlpEngine::new();
        let secret = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/");

        let (out, count) = dlp.sanitize_text(&format!("secret: {}", secret));
        assert!(count >= 1, "Bare AWS secret access key must be caught");
        assert!(!out.contains(&secret));

        let (out2, count2) = dlp.sanitize_text(&format!("AWS_SECRET_ACCESS_KEY={}", secret));
        assert!(count2 >= 1, "Assigned AWS secret access key must be caught");
        assert!(!out2.contains(&secret));
    }

    #[test]
    fn test_dlp_voyage_and_cohere() {
        let dlp = DlpEngine::new();
        let body = ["AbCdEf0123456789", "AbCdEf0123456789", "AbCdEf012345"].concat();
        let sample = format!("voyage: pa-{body} atlas: al-{body} cohere: co_{body}");
        let (out, count) = dlp.sanitize_text(&sample);
        assert!(count >= 3);
        assert!(!out.contains(&format!("pa-{body}")));
        assert!(!out.contains(&format!("al-{body}")));
        assert!(!out.contains(&format!("co_{body}")));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_mistral_context_gated() {
        let dlp = DlpEngine::new();
        let mistral_body = ["AbCdEf0123456789", "AbCdEf0123456789"].concat();
        let sample = format!("Mistral {} key: {mistral_body}", "API");
        let (out, count) = dlp.sanitize_text(&sample);
        assert!(count >= 1);
        assert!(!out.contains(&mistral_body));
        assert!(out.contains("Mistral API key: [MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_base64_secret_heuristic() {
        let dlp = DlpEngine::new().with_base64_heuristic(true);
        let standard = [
            "QWxsIHlvdXIgYmFzZTY0IGFyZS",
            "BiZWxvbmcgdG8gdXMgMTIzNDU2Nzg5MA==",
        ]
        .concat();
        let url_safe = ["JUpvlLneAyhNcpe84QYrUHWav", "-QJLlN4ncLnDDFWe6DF6g80WX6jyA"].concat();
        let sample = format!("payload: {} url: {}", standard, url_safe);
        let (out, count) = dlp.sanitize_text(&sample);
        assert!(count >= 2);
        assert!(!out.contains(&standard));
        assert!(!out.contains(&url_safe));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_base64_heuristic_ignores_hex_hashes() {
        let dlp = DlpEngine::new();
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (out, count) = dlp.sanitize_text(&format!("hash: {}", sha256));
        assert_eq!(count, 0);
        assert!(out.contains(sha256));
    }

    #[test]
    fn test_dlp_base64_in_json_preserves_framing() {
        let dlp = DlpEngine::new().with_base64_heuristic(true);
        let secret = "dGVzdGJhc2U2NGtleQdGVzdGJhc2U2NGtleQdGVzdGJhc2U2NGtleQdGVzdA==";
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"data":"{}"}}}}"#,
            secret
        );
        let (out, count) = dlp.sanitize_line(&line);
        assert!(count >= 1);
        assert!(!out.contains(secret));
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert!(parsed.to_string().contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_base64_ignores_unix_pathlike() {
        let dlp = DlpEngine::new();
        let fake_path = "aGVscG1lbnQvY2hhcnRzL2tleQ==";
        let (out, count) = dlp.sanitize_text(&format!("path: {}", fake_path));
        assert_eq!(count, 0, "Base64-like string with / should not trigger");
        assert!(out.contains(fake_path));
    }

    #[test]
    fn test_dlp_base64_ignores_windows_pathlike() {
        let dlp = DlpEngine::new();
        let fake_path = "aGVscG1lbnAcY2hhcnRzAY2hYXJl";
        let (out, count) = dlp.sanitize_text(&format!("path: {}", fake_path));
        assert_eq!(count, 0, "Base64-like string with \\ should not trigger");
        assert!(out.contains(fake_path));
    }

    #[test]
    fn test_dlp_base64_ignores_ssh_private_key_block() {
        let dlp = DlpEngine::new();
        let sample = r#"-----BEGIN OPENSSH PRIVATE KEY-----
LS0tLS1BRUdJTiBQUklWQVRFIEtFWS0tLS0t
-----END OPENSSH PRIVATE KEY-----"#;
        let (out, count) = dlp.sanitize_text(sample);
        assert_eq!(
            count, 1,
            "SSH private key block should be redacted as one unit"
        );
        assert!(!out.contains("LS0tLS1BRUdJTiBQUklWQVRFIEtFWS0tLS0t"));
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }

    #[test]
    fn test_dlp_base64_ignores_git_sha() {
        let dlp = DlpEngine::new();
        let git_sha = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
        let (out, count) = dlp.sanitize_text(&format!("commit: {}", git_sha));
        assert_eq!(count, 0, "Git SHA-like hex string should not trigger");
        assert!(out.contains(git_sha));
    }

    #[test]
    fn test_dlp_base64_ignores_mime_boundary() {
        let dlp = DlpEngine::new();
        let boundary = "=_JjJwYOdKpE4dHvR2sT9uI1oP3mNB5vC7xK8yA0eFgH";
        let sample = format!("Content-Type: multipart/mixed; boundary={}", boundary);
        let (out, count) = dlp.sanitize_text(&sample);
        assert_eq!(count, 0, "MIME boundary should not trigger");
        assert!(out.contains(boundary));
    }

    #[test]
    fn test_dlp_base64_heuristic_is_off_by_default() {
        let dlp = DlpEngine::new();
        for sample in [
            "/home/user/Projects/MyApp2/src/components/Button.tsx",
            r#"{"type":"image","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="}"#,
            r#"{"type":"audio","data":"UklGRiQAAABXQVZFZm10IBAAAAABAAEARKwAAIhYAQACABAAZGF0YQAAAAA1"}"#,
            r#""integrity": "sha512-Xj2Kp9QmVb7Rr0uLWnT3yZ8fH1cA4sE6dG5hJ2kL0mN9oP8qR7sT6uV5wX4yZ3aB2cD1eF0gH==""#,
            "fn testParseHandlesVeryLongIdentifierName42Correctly() {}",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1Xk4m7LxP0zQ8bR3sT5uV9wY2aC4dE6fG8hJ0kL1 user@host",
        ] {
            let (out, count) = dlp.sanitize_text(sample);
            assert_eq!(count, 0, "masked without opt-in: {sample}");
            assert_eq!(out, sample);
            let (line_out, line_count) = dlp.sanitize_line(sample);
            assert_eq!(line_count, 0, "masked without opt-in (line): {sample}");
            assert_eq!(line_out, sample);
        }
    }

    #[test]
    fn test_dlp_base64_heuristic_opt_in_masks_blob() {
        let dlp = DlpEngine::new().with_base64_heuristic(true);
        let (out, count) =
            dlp.sanitize_text("blob QUtJQVhYWFhYWFhYWFhYWFhYWFhYWFhYOndKYWxyWFV0bkZFTUkK end");
        assert_eq!(count, 1);
        assert!(out.contains("[MCP-MOAT-REDACTED-SECRET]"));
    }
}

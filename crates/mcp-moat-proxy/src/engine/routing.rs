//! Which client methods are forwarded.

/// Standard MCP client-to-server methods and notifications. Anything else is refused unless it
/// is listed in `allowed_methods`. `initialize` serves handshake-based revisions (2025-11-25 and
/// earlier); `server/discover` serves the stateless 2026-07-28 revision, whose requests carry
/// their protocol version in `params._meta` and pass through the same policy checks.
pub(super) const STANDARD_METHODS: &[&str] = &[
    "initialize",
    "server/discover",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "resources/subscribe",
    "resources/unsubscribe",
    "prompts/list",
    "prompts/get",
    "completion/complete",
    "logging/setLevel",
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
];

pub(super) fn method_allowed(method: &str, extra: &[String]) -> bool {
    STANDARD_METHODS.contains(&method) || extra.iter().any(|m| m == method)
}

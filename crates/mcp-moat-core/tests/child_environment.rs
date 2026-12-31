use mcp_moat_core::child_env::filter_environment;
use mcp_moat_core::PolicyConfig;
use std::ffi::OsString;

fn names(config: PolicyConfig) -> Vec<String> {
    let entries = [
        "PATH",
        "HOME",
        "USERPROFILE",
        "SYSTEMROOT",
        "TEMP",
        "LANG",
        "TERM",
        "OPENAI_API_KEY",
        "CLIENT_SECRET_VALUE",
        "GITHUB_TOKEN",
        "DB_PASSWORD",
        "TOKEN",
        "PGPASSWORD",
        "GITHUB_PAT",
        "MOAT_AUDIT_KEY",
        "MOAT_OTHER",
        "PUBLIC_VALUE",
    ];
    filter_environment(
        entries
            .into_iter()
            .map(|name| (OsString::from(name), OsString::from("value"))),
        &config,
    )
    .into_iter()
    .map(|(name, _)| name.to_string_lossy().into_owned())
    .collect()
}

#[test]
fn default_environment_removes_sensitive_names() {
    assert_eq!(
        names(PolicyConfig::default()),
        [
            "PATH",
            "HOME",
            "USERPROFILE",
            "SYSTEMROOT",
            "TEMP",
            "LANG",
            "TERM",
            "PUBLIC_VALUE"
        ]
    );
}

#[test]
fn explicit_pass_list_preserves_only_requested_secrets() {
    let config = PolicyConfig {
        pass_env: vec!["GITHUB_TOKEN".into(), "MOAT_AUDIT_KEY".into()],
        ..PolicyConfig::default()
    };
    let filtered = names(config);
    assert!(filtered.iter().any(|name| name == "GITHUB_TOKEN"));
    assert!(!filtered.iter().any(|name| name == "MOAT_AUDIT_KEY"));
    assert!(!filtered.iter().any(|name| name == "DB_PASSWORD"));
}

#[test]
fn clear_environment_keeps_base_and_explicit_names_only() {
    let config = PolicyConfig {
        clear_env: true,
        pass_env: vec!["GITHUB_TOKEN".into()],
        ..PolicyConfig::default()
    };
    let filtered = names(config);
    assert!(filtered.iter().any(|name| name == "PATH"));
    assert!(filtered.iter().any(|name| name == "GITHUB_TOKEN"));
    assert!(!filtered.iter().any(|name| name == "PUBLIC_VALUE"));
    assert!(!filtered.iter().any(|name| name == "MOAT_AUDIT_KEY"));
}

#[test]
fn disabling_scrubbing_never_exposes_audit_key() {
    let config = PolicyConfig {
        scrub_env: false,
        ..PolicyConfig::default()
    };
    let filtered = names(config);
    assert!(filtered.iter().any(|name| name == "GITHUB_TOKEN"));
    assert!(!filtered.iter().any(|name| name == "MOAT_AUDIT_KEY"));
}

#[test]
fn pass_environment_uses_platform_case_rules_for_unicode_names() {
    let entry = (OsString::from("r\u{e9}sum\u{e9}"), OsString::from("value"));
    let config = PolicyConfig {
        clear_env: true,
        pass_env: vec!["R\u{c9}SUM\u{c9}".into()],
        ..PolicyConfig::default()
    };
    let filtered = filter_environment([entry.clone()], &config);
    if cfg!(windows) {
        assert_eq!(filtered, [entry]);
    } else {
        assert!(filtered.is_empty());
    }
}

#[test]
fn scrub_env_removes_common_names_of_secrets() {
    let config = mcp_moat_core::PolicyConfig::default();
    let left = |names: &[&str]| -> Vec<String> {
        mcp_moat_core::child_env::filter_environment(
            names.iter().map(|name| (name.into(), "x".into())),
            &config,
        )
        .into_iter()
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect()
    };
    let secrets = [
        "PRIVATE_KEY",
        "MY_PRIVATE_KEY",
        "ENCRYPTION_KEY",
        "STRIPE_KEY",
        "OPENAI_KEY",
        "ACCESS_KEY",
        "APIKEY",
        "MY_APIKEY",
        "PASS",
        "PASSPHRASE",
        "SECRETS",
        "CREDENTIALS",
        "NODE_AUTH",
    ];
    assert_eq!(left(&secrets), Vec::<String>::new());
    let kept = [
        "PATH",
        "HOME",
        "SSH_AUTH_SOCK",
        "PUBLIC_KEY",
        "MY_PUBLIC_KEY",
        "KEYBOARD",
        "MONKEY",
        "AUTHOR",
    ];
    assert_eq!(left(&kept), kept);
}

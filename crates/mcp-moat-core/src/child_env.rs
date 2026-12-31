//! Environment passed to wrapped servers, shared by wrap and codegen.
use crate::PolicyConfig;
use std::ffi::OsString;

#[cfg(windows)]
fn same_env_name(left: &str, right: &str) -> bool {
    use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

    if left.is_ascii() && right.is_ascii() {
        return left.eq_ignore_ascii_case(right);
    }

    let left: Vec<_> = left.encode_utf16().collect();
    let right: Vec<_> = right.encode_utf16().collect();
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    // Both pointers refer to live UTF-16 slices of the specified lengths.
    (unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) })
        == CSTR_EQUAL
}

#[cfg(not(windows))]
fn same_env_name(left: &str, right: &str) -> bool {
    left == right
}

pub fn filter_environment(
    entries: impl IntoIterator<Item = (OsString, OsString)>,
    config: &PolicyConfig,
) -> Vec<(OsString, OsString)> {
    entries
        .into_iter()
        .filter(|(name, _)| {
            let Some(name) = name.to_str() else {
                return !config.clear_env && !config.scrub_env;
            };
            let upper = name.to_ascii_uppercase();
            // The audit authenticator is private even when scrubbing is disabled.
            if same_env_name(&upper, "MOAT_AUDIT_KEY") {
                return false;
            }
            let passed = config
                .pass_env
                .iter()
                .any(|allowed| same_env_name(allowed, name));
            if passed {
                return true;
            }
            if config.clear_env {
                return matches!(
                    upper.as_str(),
                    "PATH"
                        | "PATHEXT"
                        | "HOME"
                        | "USERPROFILE"
                        | "SYSTEMROOT"
                        | "WINDIR"
                        | "COMSPEC"
                        | "TEMP"
                        | "TMP"
                        | "LANG"
                        | "LC_ALL"
                        | "LC_CTYPE"
                        | "TERM"
                );
            }
            !config.scrub_env
                || !(matches!(
                    upper.as_str(),
                    "TOKEN"
                        | "SECRET"
                        | "PASSWORD"
                        | "API_KEY"
                        | "SECRET_KEY"
                        | "PGPASSWORD"
                        | "PASS"
                        | "PASSWD"
                        | "PASSPHRASE"
                        | "APIKEY"
                        | "SECRETS"
                        | "CREDENTIALS"
                        | "MYSQL_PWD"
                        | "PGPASSFILE"
                        | "AWS_ACCESS_KEY_ID"
                        | "AWS_WEB_IDENTITY_TOKEN_FILE"
                        | "AWS_SHARED_CREDENTIALS_FILE"
                        | "GOOGLE_APPLICATION_CREDENTIALS"
                        | "KUBECONFIG"
                        | "DOCKER_AUTH_CONFIG"
                        | "GIT_DIR"
                        | "GIT_WORK_TREE"
                        | "GIT_COMMON_DIR"
                        | "GIT_INDEX_FILE"
                        | "GIT_OBJECT_DIRECTORY"
                        | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                        | "GIT_CONFIG"
                        | "GIT_CONFIG_COUNT"
                        | "GIT_CONFIG_GLOBAL"
                        | "GIT_CONFIG_SYSTEM"
                        | "GIT_CONFIG_NOSYSTEM"
                        | "GIT_CONFIG_PARAMETERS"
                        | "GIT_EXEC_PATH"
                        | "GIT_TEMPLATE_DIR"
                        | "GIT_PAGER"
                        | "GIT_EDITOR"
                        | "GIT_SEQUENCE_EDITOR"
                        | "GIT_EXTERNAL_DIFF"
                        | "GIT_ASKPASS"
                        | "GIT_PROXY_COMMAND"
                        | "GIT_SSL_NO_VERIFY"
                        | "GLIBC_TUNABLES"
                        | "NODE_OPTIONS"
                        | "NODE_TLS_REJECT_UNAUTHORIZED"
                        | "PYTHONPATH"
                        | "PYTHONSTARTUP"
                        | "PERL5OPT"
                        | "RUBYOPT"
                        | "JAVA_TOOL_OPTIONS"
                        | "_JAVA_OPTIONS"
                        | "JDK_JAVA_OPTIONS"
                        | "BASH_ENV"
                        | "ENV"
                        | "ZDOTDIR"
                        | "RUSTC_WRAPPER"
                ) || (upper.ends_with("_KEY") && !upper.ends_with("PUBLIC_KEY"))
                    || upper.ends_with("_APIKEY")
                    || upper.ends_with("_AUTH")
                    || upper.ends_with("_PASSPHRASE")
                    || upper.ends_with("_PAT")
                    || upper.contains("_SECRET")
                    || upper.ends_with("_TOKEN")
                    || upper.ends_with("_PASSWORD")
                    || upper.ends_with("_PASS")
                    || upper.ends_with("_PWD")
                    || upper.ends_with("_PASSWD")
                    || upper.ends_with("_CREDENTIALS")
                    || upper.ends_with("_TOKEN_FILE")
                    || upper.ends_with("_PASSWORD_FILE")
                    || upper.ends_with("_API_KEY_FILE")
                    || upper.starts_with("MOAT_")
                    || upper.starts_with("GIT_CONFIG_KEY_")
                    || upper.starts_with("GIT_CONFIG_VALUE_")
                    || upper.starts_with("GIT_SSH")
                    || upper.starts_with("LD_")
                    || upper.starts_with("DYLD_")
                    || upper.starts_with("BASH_FUNC_"))
        })
        .collect()
}

/// Replace inherited variables without changing the parent process environment.
pub fn configure_child(command: &mut std::process::Command, config: &PolicyConfig) {
    command
        .env_clear()
        .envs(filter_environment(std::env::vars_os(), config));
}

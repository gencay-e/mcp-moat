//! `schemas/moat.schema.json` against the real configuration parser: the repository `moat.toml`,
//! every built-in preset and every TOML code block in `README.md` and `docs/` must pass both,
//! and the schema must name exactly the keys `PolicyConfig` and `PresetConfig` read.
use mcp_moat_core::{PolicyConfig, PresetConfig};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn schema() -> Value {
    let text = std::fs::read_to_string(repo().join("schemas/moat.schema.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn validator() -> jsonschema::Validator {
    jsonschema::validator_for(&schema()).unwrap()
}

/// TOML text as the JSON value the schema sees.
fn toml_json(text: &str) -> Value {
    serde_json::to_value(toml::from_str::<toml::Value>(text).unwrap()).unwrap()
}

/// Checks one config text with the schema and with the parser `moat check` uses.
fn assert_valid(text: &str, origin: &str) {
    let errors: Vec<String> = validator()
        .iter_errors(&toml_json(text))
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{origin}: schema rejects it: {errors:?}");
    if let Err(e) = toml::from_str::<PolicyConfig>(text) {
        panic!("{origin}: moat rejects it: {e}");
    }
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

#[test]
fn schema_names_exactly_the_config_keys() {
    let schema = schema();
    let config = PolicyConfig {
        protected_files: vec![PathBuf::from("x")],
        blocked_files: vec!["x".to_string()],
        ..PolicyConfig::default()
    };
    assert_eq!(
        keys(&schema["properties"]),
        keys(&serde_json::to_value(config).unwrap())
    );
    assert_eq!(
        keys(&schema["$defs"]["preset"]["properties"]),
        keys(&serde_json::to_value(PresetConfig::default()).unwrap())
    );
}

#[test]
fn repository_moat_toml_is_valid() {
    let text = std::fs::read_to_string(repo().join("moat.toml")).unwrap();
    assert_valid(&text, "moat.toml");
}

#[test]
fn builtin_presets_are_valid() {
    let names = [
        "filesystem",
        "git",
        "fetch",
        "sqlite",
        "memory",
        "postgres",
        "playwright",
    ];
    let preset_schema = json!({"$ref": "#/$defs/preset", "$defs": schema()["$defs"]});
    let preset_validator = jsonschema::validator_for(&preset_schema).unwrap();
    for name in names {
        let preset = PolicyConfig::get_builtin_preset(name).unwrap();
        let mut value = serde_json::to_value(&preset).unwrap();
        // unset options serialize as null; TOML has no null
        value.as_object_mut().unwrap().retain(|_, v| !v.is_null());
        let errors: Vec<String> = preset_validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "preset {name}: {errors:?}");
        let text = format!(
            "[presets.{name}]\n{}",
            toml::to_string(&serde_json::from_value::<toml::Value>(value).unwrap()).unwrap()
        );
        assert_valid(&text, &format!("preset {name}"));
    }
}

/// Every ```toml block in README.md and docs/*.md, once as written and once with commented-out
/// settings (`# key = value`) switched on.
#[test]
fn documented_toml_examples_are_valid() {
    let mut files = vec![repo().join("README.md")];
    for entry in std::fs::read_dir(repo().join("docs")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "md") {
            files.push(path);
        }
    }
    let setting = regex::Regex::new(r"^#\s?([a-z_]+\s*=.*)$").unwrap();
    let mut blocks = 0;
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let mut block: Option<Vec<&str>> = None;
        for (number, line) in text.lines().enumerate() {
            match (&mut block, line.trim_start()) {
                (None, l) if l.starts_with("```toml") => block = Some(Vec::new()),
                (Some(lines), l) if l.starts_with("```") => {
                    let origin = format!("{}:{}", file.display(), number + 1);
                    let written = lines.join("\n");
                    assert_valid(&written, &origin);
                    let enabled: Vec<String> = lines
                        .iter()
                        .map(|l| setting.replace(l, "$1").into_owned())
                        .collect();
                    assert_valid(&enabled.join("\n"), &format!("{origin} (comments enabled)"));
                    blocks += 1;
                    block = None;
                }
                (Some(lines), _) => lines.push(line),
                (None, _) => {}
            }
        }
    }
    assert!(blocks >= 1, "no TOML examples found");
}

#[test]
fn schema_and_parser_reject_the_same_mistakes() {
    for bad in [
        "compact_schema = true\n",
        "read_only = \"yes\"\n",
        "audit_level = \"everything\"\n",
        "[presets.git]\nreadOnly = true\n",
        "max_output_bytes = -1\n",
    ] {
        assert!(
            !validator().is_valid(&toml_json(bad)),
            "schema accepts {bad:?}"
        );
        assert!(
            toml::from_str::<PolicyConfig>(bad).is_err(),
            "moat accepts {bad:?}"
        );
    }
}

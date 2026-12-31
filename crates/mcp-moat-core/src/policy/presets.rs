//! Built-in presets and how a preset is applied to a configuration.
use super::*;

impl PolicyConfig {
    /// Built-in presets never set `allowed_paths` and never turn `read_only` or
    /// `require_approval_on_write` off: they are applied after the config file and would loosen it.
    pub fn get_builtin_preset(name: &str) -> Option<PresetConfig> {
        match name.to_ascii_lowercase().as_str() {
            "filesystem" => Some(PresetConfig {
                allowed_paths: None,
                read_only: None,
                require_approval_on_write: None,
                blocked_commands: None,
                blocked_commands_regex: None,
                always_allow_tools: Some(vec![
                    "list_directory".to_string(),
                    "read_file".to_string(),
                    "search_files".to_string(),
                    "grep".to_string(),
                    "get_file_info".to_string(),
                    "list_allowed_directories".to_string(),
                ]),
                custom_modifying_tools: Some(vec![
                    "write_file".to_string(),
                    "edit_file".to_string(),
                    "create_directory".to_string(),
                    "move_file".to_string(),
                    "delete_file".to_string(),
                ]),
                custom_always_allow_tools: None,
                custom_path_keys: None,
                non_file_tools: None,
                ignore_path_keys: None,
                custom_command_keys: None,
                compact_schemas: None,
                max_output_bytes: None,
                hidden_tools: None,
            }),
            "git" => Some(PresetConfig {
                allowed_paths: None,
                read_only: None,
                require_approval_on_write: None,
                blocked_commands: Some(vec![
                    "git push --force".to_string(),
                    "git push -f".to_string(),
                    "git reset --hard".to_string(),
                    "git clean -fdx".to_string(),
                    "git clean -f".to_string(),
                ]),
                blocked_commands_regex: None,
                always_allow_tools: Some(vec![
                    "git_status".to_string(),
                    "git_diff".to_string(),
                    "git_log".to_string(),
                    "git_show".to_string(),
                    "git_branch".to_string(),
                    "git_diff_unstaged".to_string(),
                    "git_diff_staged".to_string(),
                    "git_diff_summary".to_string(),
                    "git_remote".to_string(),
                    // Local, recoverable operations. git_push, git_reset, git_merge and git_checkout
                    // are classified as modifying but not authorized: they ask the operator. A
                    // checkout can bring in a moat.toml, .mcp.json or .claude from another branch.
                    "git_add".to_string(),
                    "git_commit".to_string(),
                    "git_create_branch".to_string(),
                ]),
                custom_modifying_tools: Some(vec![
                    "git_commit".to_string(),
                    "git_push".to_string(),
                    "git_checkout".to_string(),
                    "git_switch".to_string(),
                    "git_restore".to_string(),
                    "git_reset".to_string(),
                    "git_merge".to_string(),
                    "git_add".to_string(),
                    "git_create_branch".to_string(),
                    "git_config".to_string(),
                    "git_apply".to_string(),
                    "git_archive".to_string(),
                    "git_clean".to_string(),
                    "git_stash".to_string(),
                    "git_tag".to_string(),
                    "git_rebase".to_string(),
                    "git_cherry_pick".to_string(),
                    "git_revert".to_string(),
                    "git_pull".to_string(),
                    "git_init".to_string(),
                    "git_clone".to_string(),
                ]),
                custom_always_allow_tools: None,
                custom_path_keys: None,
                non_file_tools: None,
                // Values of these keys are revisions, branch names or messages, not paths.
                ignore_path_keys: Some(vec![
                    "target".to_string(),
                    "source".to_string(),
                    "from".to_string(),
                    "to".to_string(),
                    "revision".to_string(),
                    "branch_name".to_string(),
                    "base_branch".to_string(),
                    "start_point".to_string(),
                    "commit".to_string(),
                    "message".to_string(),
                ]),
                custom_command_keys: Some(vec!["command".to_string()]),
                compact_schemas: None,
                max_output_bytes: None,
                hidden_tools: None,
            }),
            "fetch" => Some(PresetConfig {
                allowed_paths: None,
                read_only: Some(true),
                require_approval_on_write: None,
                blocked_commands: None,
                blocked_commands_regex: None,
                always_allow_tools: Some(vec![
                    "fetch".to_string(),
                    "http_get".to_string(),
                    "web_search".to_string(),
                    "read_url".to_string(),
                ]),
                custom_modifying_tools: Some(vec![
                    "http_post".to_string(),
                    "http_put".to_string(),
                    "http_delete".to_string(),
                    "http_patch".to_string(),
                ]),
                custom_always_allow_tools: None,
                custom_path_keys: None,
                non_file_tools: Some(vec![
                    "fetch".to_string(),
                    "http_get".to_string(),
                    "web_search".to_string(),
                    "read_url".to_string(),
                ]),
                ignore_path_keys: None,
                custom_command_keys: None,
                compact_schemas: None,
                max_output_bytes: None,
                hidden_tools: None,
            }),
            "sqlite" => Some(PresetConfig {
                allowed_paths: None,
                read_only: None,
                require_approval_on_write: None,
                blocked_commands: None,
                blocked_commands_regex: None,
                always_allow_tools: Some(vec![
                    "read_query".to_string(),
                    "list_tables".to_string(),
                    "describe_table".to_string(),
                    "show_schema".to_string(),
                ]),
                custom_modifying_tools: Some(vec![
                    "write_query".to_string(),
                    "execute_query".to_string(),
                    "create_table".to_string(),
                    "drop_table".to_string(),
                    "append_insight".to_string(),
                ]),
                custom_always_allow_tools: None,
                custom_path_keys: Some(vec![
                    "path".to_string(),
                    "database".to_string(),
                    "db_path".to_string(),
                ]),
                non_file_tools: Some(vec![
                    "read_query".to_string(),
                    "list_tables".to_string(),
                    "describe_table".to_string(),
                    "show_schema".to_string(),
                    "write_query".to_string(),
                    "execute_query".to_string(),
                    "create_table".to_string(),
                    "drop_table".to_string(),
                    "append_insight".to_string(),
                ]),
                ignore_path_keys: None,
                custom_command_keys: None,
                compact_schemas: None,
                max_output_bytes: None,
                hidden_tools: None,
            }),
            "memory" => Some(PresetConfig {
                allowed_paths: None,
                read_only: None,
                require_approval_on_write: None,
                blocked_commands: None,
                blocked_commands_regex: None,
                always_allow_tools: Some(vec![
                    "read_graph".to_string(),
                    "search_nodes".to_string(),
                    "open_nodes".to_string(),
                ]),
                custom_modifying_tools: Some(vec![
                    "create_entities".to_string(),
                    "create_relations".to_string(),
                    "delete_entities".to_string(),
                    "delete_observations".to_string(),
                    "delete_relations".to_string(),
                    "add_observations".to_string(),
                ]),
                custom_always_allow_tools: None,
                custom_path_keys: None,
                non_file_tools: Some(vec![
                    "read_graph".to_string(),
                    "search_nodes".to_string(),
                    "open_nodes".to_string(),
                    "create_entities".to_string(),
                    "create_relations".to_string(),
                    "delete_entities".to_string(),
                    "delete_observations".to_string(),
                    "delete_relations".to_string(),
                    "add_observations".to_string(),
                ]),
                // Relations are {from, to, relationType} with entity names, not paths. Applies
                // to the tools of this preset only.
                ignore_path_keys: Some(vec!["from".to_string(), "to".to_string()]),
                custom_command_keys: None,
                compact_schemas: None,
                max_output_bytes: None,
                hidden_tools: None,
            }),
            "postgres" => {
                let mut preset = Self::get_builtin_preset("sqlite")?;
                let generic = "query".to_string();
                preset
                    .custom_modifying_tools
                    .as_mut()?
                    .push(generic.clone());
                preset.non_file_tools.as_mut()?.push(generic);
                Some(preset)
            }
            "playwright" => {
                let reads: Vec<String> = [
                    "browser_navigate",
                    "browser_navigate_back",
                    "browser_snapshot",
                    "browser_tabs",
                    "browser_wait_for",
                    "browser_find",
                    "browser_console_messages",
                    "browser_network_requests",
                    "browser_network_request",
                    "browser_resize",
                    "browser_close",
                ]
                .into_iter()
                .map(str::to_string)
                .collect();
                let writes: Vec<String> = [
                    "browser_evaluate",
                    "browser_run_code",
                    "browser_run_code_unsafe",
                    "browser_handle_dialog",
                    "browser_hover",
                    "browser_drop",
                    "browser_file_upload",
                    "browser_download",
                    "browser_take_screenshot",
                    "browser_click",
                    "browser_type",
                    "browser_fill_form",
                    "browser_press_key",
                    "browser_drag",
                    "browser_select_option",
                ]
                .into_iter()
                .map(str::to_string)
                .collect();
                let non_file = reads.iter().chain(&writes).cloned().collect();
                Some(PresetConfig {
                    always_allow_tools: Some(reads),
                    custom_modifying_tools: Some(writes),
                    non_file_tools: Some(non_file),
                    // References to page elements such as `e2` or `//button`, not files.
                    ignore_path_keys: Some(
                        ["target", "startTarget", "endTarget"]
                            .map(str::to_string)
                            .to_vec(),
                    ),
                    ..PresetConfig::default()
                })
            }
            _ => None,
        }
    }

    /// True if a built-in preset names this tool, so its arguments are known.
    pub(super) fn is_builtin_preset_tool(tool_name: &str) -> bool {
        [
            "filesystem",
            "git",
            "fetch",
            "sqlite",
            "memory",
            "postgres",
            "playwright",
        ]
        .into_iter()
        .filter_map(Self::get_builtin_preset)
        .any(|preset| {
            [&preset.always_allow_tools, &preset.custom_modifying_tools]
                .into_iter()
                .flatten()
                .flatten()
                .any(|tool| tool == tool_name)
        })
    }

    pub fn apply_preset(&mut self, name: &str) -> Result<()> {
        let preset = self
            .presets
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .or_else(|| Self::get_builtin_preset(name))
            .ok_or_else(|| {
                MoatError::PolicyViolation(format!(
                    "Unknown preset '{}'. Available built-in presets: filesystem, git, fetch, sqlite, memory, postgres, playwright",
                    name
                ))
            })?;

        // Tools of this preset: its ignore_path_keys apply to these tools only.
        let preset_tools: Vec<String> = [
            &preset.always_allow_tools,
            &preset.custom_always_allow_tools,
            &preset.custom_modifying_tools,
            &preset.non_file_tools,
        ]
        .into_iter()
        .flatten()
        .flatten()
        .cloned()
        .collect();

        if let Some(paths) = preset.allowed_paths {
            self.allowed_paths = paths;
        }
        if let Some(ro) = preset.read_only {
            self.read_only = ro;
        }
        if let Some(req_app) = preset.require_approval_on_write {
            self.require_approval_on_write = req_app;
        }
        if let Some(cmds) = preset.blocked_commands {
            for cmd in cmds {
                if !self.blocked_commands.contains(&cmd) {
                    self.blocked_commands.push(cmd);
                }
            }
        }
        if let Some(regexes) = preset.blocked_commands_regex {
            for r in regexes {
                if !self.blocked_commands_regex.contains(&r) {
                    self.blocked_commands_regex.push(r);
                }
            }
        }
        if let Some(tools) = preset.always_allow_tools {
            for t in tools {
                if !self.always_allow_tools.contains(&t) {
                    self.always_allow_tools.push(t);
                }
            }
        }
        if let Some(mod_tools) = preset.custom_modifying_tools {
            for mt in mod_tools {
                if !self.custom_modifying_tools.contains(&mt) {
                    self.custom_modifying_tools.push(mt);
                }
            }
        }
        if let Some(always_tools) = preset.custom_always_allow_tools {
            for at in always_tools {
                if !self.custom_always_allow_tools.contains(&at) {
                    self.custom_always_allow_tools.push(at);
                }
            }
        }
        if let Some(path_keys) = preset.custom_path_keys {
            for pk in path_keys {
                if !self.custom_path_keys.contains(&pk) {
                    self.custom_path_keys.push(pk);
                }
            }
        }
        if let Some(tools) = preset.non_file_tools {
            for t in tools {
                if !self.non_file_tools.contains(&t) {
                    self.non_file_tools.push(t);
                }
            }
        }
        if let Some(ignore_keys) = preset.ignore_path_keys {
            for tool in &preset_tools {
                let entry = self.tool_ignore_path_keys.entry(tool.clone()).or_default();
                for ik in &ignore_keys {
                    if !entry.contains(ik) {
                        entry.push(ik.clone());
                    }
                }
            }
        }
        if let Some(cmd_keys) = preset.custom_command_keys {
            for ck in cmd_keys {
                if !self.custom_command_keys.contains(&ck) {
                    self.custom_command_keys.push(ck);
                }
            }
        }
        if let Some(compact) = preset.compact_schemas {
            self.compact_schemas = compact;
        }
        if let Some(max_out) = preset.max_output_bytes {
            self.max_output_bytes = Some(max_out);
        }
        if let Some(hidden) = preset.hidden_tools {
            for ht in hidden {
                if !self.hidden_tools.contains(&ht) {
                    self.hidden_tools.push(ht);
                }
            }
        }

        Ok(())
    }
}

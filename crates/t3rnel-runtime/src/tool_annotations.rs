//! Explicit MCP tool annotations for the built-in tools.
//!
//! MCP clients may use `readOnlyHint` / `destructiveHint` to decide whether a
//! call needs confirmation, so the hints must never be guessed. Each built-in
//! tool is classified here by exact name. Anything not listed (skill tools,
//! plugin tools, tools proxied from other MCP servers) gets the
//! specification's worst-case defaults: it may modify its environment,
//! may be destructive, is not idempotent and reaches the outside world.
//!
//! A test in this module fails when a built-in tool is added to
//! `tool_runner::builtin_tool_definitions` without being classified, and when
//! a classification names a tool that no longer exists.

use serde_json::{json, Value};

/// How a tool behaves, from the point of view of an MCP client deciding
/// whether to ask the human first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClass {
    /// Reads local state only.
    ReadLocal,
    /// Reads, but contacts or reads from the outside world.
    ReadOpen,
    /// Adds or updates local state without deleting or overwriting.
    WriteAdditive,
    /// Adds or triggers something outside the machine (costs, messages).
    WriteAdditiveOpen,
    /// Can delete or overwrite local state.
    DestructiveLocal,
    /// Can have arbitrary or irreversible effects, local or external.
    External,
}

impl ToolClass {
    /// The four MCP hints for this class.
    pub fn hints(self) -> Value {
        let (read_only, destructive, idempotent, open_world) = match self {
            ToolClass::ReadLocal => (true, false, true, false),
            ToolClass::ReadOpen => (true, false, true, true),
            ToolClass::WriteAdditive => (false, false, false, false),
            ToolClass::WriteAdditiveOpen => (false, false, false, true),
            ToolClass::DestructiveLocal => (false, true, false, false),
            ToolClass::External => (false, true, false, true),
        };
        json!({
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": open_world,
        })
    }
}

use ToolClass::{
    DestructiveLocal as D, External as X, ReadLocal as R, ReadOpen as RO, WriteAdditive as A,
    WriteAdditiveOpen as AO,
};

/// Every built-in tool, classified by exact name.
pub const BUILTIN_TOOL_CLASSES: &[(&str, ToolClass)] = &[
    // Files
    ("file_read", R),
    ("fs.read", R),
    ("file_list", R),
    ("file_write", D),
    ("create_directory", A),
    ("apply_patch", D),
    ("fs.propose_patch", A),
    // Web
    ("web_fetch", RO),
    ("web_access_plan", RO),
    ("web_search", RO),
    ("location_get", RO),
    ("a2a_discover", RO),
    // Shell and processes
    ("shell_exec", X),
    ("shell.exec", X),
    ("docker_exec", X),
    ("process_start", X),
    ("process_write", X),
    ("process_poll", R),
    ("process_list", R),
    ("process_kill", D),
    // Agents
    ("agent_list", R),
    ("agent_find", R),
    ("agent_spawn", A),
    ("agent_activate", A),
    ("agent_kill", D),
    ("agent_send", X),
    ("agent_grant_rights", X),
    ("agent_update_shell_policy", X),
    // Memory, knowledge, tasks, events
    ("memory_store", A),
    ("memory_recall", R),
    // Unified memory. Supersede, expire and restore keep the version chain, so none deletes.
    ("memory_search", R),
    ("memory_ls", R),
    ("memory_brief", R),
    ("memory_get", R),
    ("memory_history", R),
    ("memory_events", R),
    ("memory_conflicts", R),
    ("memory_handover", A),
    ("memory_remember", A),
    ("memory_supersede", A),
    ("memory_expire", A),
    ("memory_restore", A),
    ("knowledge_add_entity", A),
    ("knowledge_add_relation", A),
    ("knowledge_query", R),
    ("task_post", A),
    ("task_claim", A),
    ("task_complete", A),
    ("task_list", R),
    ("event_publish", A),
    // Scheduling
    ("schedule_create", A),
    ("schedule_list", R),
    ("schedule_delete", D),
    ("cron_create", A),
    ("cron_list", R),
    ("cron_cancel", D),
    // Browser
    ("browser_navigate", X),
    ("browser_click", X),
    ("browser_type", X),
    ("browser_fill", X),
    ("browser_press", X),
    ("browser_select", X),
    ("browser_run_js", X),
    ("browser_back", X),
    ("browser_forward", X),
    ("browser_reload", X),
    ("browser_screenshot", RO),
    ("browser_read_page", RO),
    ("browser_snapshot", RO),
    ("browser_health", R),
    ("browser_list_tabs", R),
    ("browser_wait", R),
    ("browser_switch_tab", A),
    ("browser_scroll", A),
    ("browser_hover", A),
    ("browser_close_tab", D),
    ("browser_close", D),
    // Media
    ("image_analyze", RO),
    ("media_describe", RO),
    ("media_transcribe", RO),
    ("speech_to_text", RO),
    ("image_generate", AO),
    ("text_to_speech", AO),
    // Channels, hands, IDE, external MCP, skills
    ("channel_send", X),
    ("a2a_send", X),
    ("hand_list", R),
    ("hand_status", R),
    ("hand_activate", X),
    ("hand_deactivate", D),
    ("ide_delegate", X),
    ("ide_poll", R),
    ("mcp_invoke", X),
    ("skill_list", R),
    ("skill_describe", R),
    ("skill_execute", X),
    // Misc
    ("system_time", R),
    ("canvas_present", A),
    ("t3rnel_test_surface", A),
];

/// Class for a tool name, or `None` when the tool is not a classified built-in.
pub fn class_of(name: &str) -> Option<ToolClass> {
    BUILTIN_TOOL_CLASSES.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
}

/// MCP annotation hints for a tool name. Unclassified tools get the
/// specification's worst-case defaults.
pub fn annotations_for(name: &str) -> Value {
    class_of(name).unwrap_or(ToolClass::External).hints()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_builtin_tool_is_classified_and_nothing_stale() {
        let builtin: HashSet<String> = crate::tool_runner::builtin_tool_definitions()
            .into_iter()
            .map(|t| t.name)
            .collect();
        let classified: HashSet<String> =
            BUILTIN_TOOL_CLASSES.iter().map(|(n, _)| (*n).to_string()).collect();

        let mut unclassified: Vec<_> = builtin.difference(&classified).cloned().collect();
        unclassified.sort();
        assert!(unclassified.is_empty(), "built-in tools without an explicit class: {unclassified:?}");

        let mut stale: Vec<_> = classified.difference(&builtin).cloned().collect();
        stale.sort();
        assert!(stale.is_empty(), "classified names that are not built-in tools: {stale:?}");
    }

    #[test]
    fn table_has_no_duplicate_names() {
        let mut seen = HashSet::new();
        for (n, _) in BUILTIN_TOOL_CLASSES {
            assert!(seen.insert(*n), "duplicate classification for {n}");
        }
    }

    #[test]
    fn unknown_tools_get_worst_case_hints() {
        let h = annotations_for("get_something_that_sounds_safe");
        assert_eq!(h["readOnlyHint"], false);
        assert_eq!(h["destructiveHint"], true);
        assert_eq!(h["idempotentHint"], false);
        assert_eq!(h["openWorldHint"], true);
    }

    #[test]
    fn a_name_that_sounds_read_only_is_not_trusted() {
        // The old heuristic marked anything containing "get"/"list"/"status" read-only.
        for name in ["agent_grant_rights", "shell_exec", "process_write", "hand_activate"] {
            assert_eq!(annotations_for(name)["readOnlyHint"], false, "{name}");
        }
        for name in ["file_read", "agent_list", "task_list", "system_time"] {
            assert_eq!(annotations_for(name)["readOnlyHint"], true, "{name}");
        }
    }

    #[test]
    fn read_only_tools_are_never_destructive() {
        for (n, c) in BUILTIN_TOOL_CLASSES {
            let h = c.hints();
            if h["readOnlyHint"] == true {
                assert_eq!(h["destructiveHint"], false, "{n}");
            }
        }
    }
}

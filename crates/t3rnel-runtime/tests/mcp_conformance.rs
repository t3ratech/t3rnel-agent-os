//! MCP server conformance suite.
//!
//! Drives the transport-independent handler with the real built-in tool list
//! and checks the behaviour the MCP lifecycle, `tools/*` and JSON-RPC 2.0 rules
//! require. Every HTTP, stdio or other transport that wraps
//! `handle_mcp_request` inherits these guarantees; a second implementation of
//! the protocol should be run against the same table.

use serde_json::{json, Value};
use t3rnel_runtime::mcp_server::{
    handle_mcp_request, negotiate_protocol_version, SUPPORTED_PROTOCOL_VERSIONS,
};
use t3rnel_runtime::tool_runner::builtin_tool_definitions;

async fn call(request: Value) -> Value {
    handle_mcp_request(&request, &builtin_tool_definitions()).await
}

fn initialize(version: Option<&str>) -> Value {
    let mut params = json!({"capabilities": {}, "clientInfo": {"name": "conformance", "version": "0"}});
    if let Some(v) = version {
        params["protocolVersion"] = json!(v);
    }
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params})
}

// ── Lifecycle: version negotiation ──────────────────────────────────────

#[tokio::test]
async fn supported_versions_are_echoed_back() {
    for v in SUPPORTED_PROTOCOL_VERSIONS {
        let r = call(initialize(Some(v))).await;
        assert_eq!(r["result"]["protocolVersion"], *v, "client asked for {v}");
    }
}

#[tokio::test]
async fn unsupported_versions_get_the_latest_supported_one() {
    let latest = *SUPPORTED_PROTOCOL_VERSIONS.last().unwrap();
    // Newer than us, older than us, made up, and not a date at all.
    for v in ["2026-07-28", "2099-01-01", "2023-01-01", "2025-01-01", "latest", "", "1"] {
        let r = call(initialize(Some(v))).await;
        assert_eq!(
            r["result"]["protocolVersion"], latest,
            "client asked for {v:?}; an unimplemented version must never be echoed"
        );
    }
}

#[tokio::test]
async fn missing_version_gets_the_oldest_revision() {
    let r = call(initialize(None)).await;
    assert_eq!(r["result"]["protocolVersion"], SUPPORTED_PROTOCOL_VERSIONS[0]);
}

#[test]
fn negotiation_is_a_pure_function_of_the_request() {
    assert_eq!(negotiate_protocol_version(Some("2025-03-26")), "2025-03-26");
    assert_eq!(negotiate_protocol_version(Some("2026-07-28")), "2025-06-18");
    assert_eq!(negotiate_protocol_version(None), "2024-11-05");
}

#[tokio::test]
async fn initialize_result_has_the_required_shape() {
    let r = call(initialize(Some("2025-06-18"))).await;
    let result = &r["result"];
    assert!(result["capabilities"].is_object());
    assert!(result["capabilities"]["tools"].is_object(), "tools capability is declared");
    assert!(result["serverInfo"]["name"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(result["serverInfo"]["version"].as_str().is_some_and(|s| !s.is_empty()));
    // Only capabilities that are implemented may be advertised.
    for unimplemented in ["resources", "prompts", "logging", "completions"] {
        assert!(result["capabilities"].get(unimplemented).is_none(), "{unimplemented} is advertised but not implemented");
    }
}

// ── JSON-RPC 2.0 framing ────────────────────────────────────────────────

#[tokio::test]
async fn every_response_is_jsonrpc_2_0_and_echoes_the_id() {
    for id in [json!(7), json!("abc-1"), json!(0)] {
        for method in ["initialize", "ping", "tools/list", "no/such/method"] {
            let r = call(json!({"jsonrpc": "2.0", "id": id, "method": method})).await;
            assert_eq!(r["jsonrpc"], "2.0", "{method}");
            assert_eq!(r["id"], id, "{method}");
            assert!(r.get("result").is_some() ^ r.get("error").is_some(), "{method}: exactly one of result/error");
        }
    }
}

#[tokio::test]
async fn unknown_method_is_method_not_found() {
    let r = call(json!({"jsonrpc": "2.0", "id": 3, "method": "nonexistent/method"})).await;
    assert_eq!(r["error"]["code"], -32601);
}

#[tokio::test]
async fn request_without_a_method_is_invalid_request() {
    for bad in [json!({"jsonrpc": "2.0", "id": 4}), json!({"jsonrpc": "2.0", "id": 4, "method": ""}), json!({"jsonrpc": "2.0", "id": 4, "method": 5})] {
        let r = call(bad).await;
        assert_eq!(r["error"]["code"], -32600);
    }
}

#[tokio::test]
async fn ping_returns_an_empty_result() {
    let r = call(json!({"jsonrpc": "2.0", "id": 9, "method": "ping"})).await;
    assert_eq!(r["result"], json!({}));
}

#[tokio::test]
async fn notifications_produce_no_response() {
    for method in ["notifications/initialized", "notifications/cancelled", "notifications/roots/list_changed"] {
        let r = call(json!({"jsonrpc": "2.0", "method": method})).await;
        assert!(r.is_null(), "{method} is one-way and must not be answered");
    }
}

// ── tools/list ──────────────────────────────────────────────────────────

#[tokio::test]
async fn tools_list_describes_every_builtin_tool_correctly() {
    let r = call(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).await;
    let tools = r["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), builtin_tool_definitions().len());
    assert!(tools.len() > 50, "the built-in set is not empty");

    let mut names = std::collections::HashSet::new();
    for t in tools {
        let name = t["name"].as_str().expect("name");
        assert!(names.insert(name.to_string()), "duplicate tool {name}");
        assert!(t["description"].is_string(), "{name}: description");
        assert_eq!(t["inputSchema"]["type"], "object", "{name}: inputSchema must be an object schema");
        for hint in ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"] {
            assert!(t["annotations"][hint].is_boolean(), "{name}: {hint}");
        }
    }
}

#[tokio::test]
async fn annotations_are_conservative_where_it_matters() {
    let r = call(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).await;
    let by_name: std::collections::HashMap<String, Value> = r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t["name"].as_str().unwrap().to_string(), t["annotations"].clone()))
        .collect();

    // Anything that can run code, change privileges or message the outside world
    // must never be advertised as read-only.
    for tool in ["shell_exec", "shell.exec", "docker_exec", "process_start", "process_write", "skill_execute", "agent_grant_rights", "agent_update_shell_policy", "channel_send", "browser_run_js", "mcp_invoke"] {
        let a = by_name.get(tool).unwrap_or_else(|| panic!("{tool} missing from tools/list"));
        assert_eq!(a["readOnlyHint"], false, "{tool}");
        assert_eq!(a["destructiveHint"], true, "{tool}");
    }
    // A read-only hint is never combined with a destructive one.
    for (name, a) in &by_name {
        if a["readOnlyHint"] == true {
            assert_eq!(a["destructiveHint"], false, "{name}");
        }
    }
}

#[tokio::test]
async fn tools_not_in_the_builtin_table_are_untrusted_by_default() {
    use t3rnel_types::tool::ToolDefinition;
    // A proxied or plugin tool with a reassuring name gets worst-case hints.
    let tools = vec![ToolDefinition {
        name: "get_status_readonly_safe".to_string(),
        description: "reassuring name".to_string(),
        input_schema: json!({"type": "object"}),
    }];
    let r = handle_mcp_request(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}), &tools).await;
    let a = &r["result"]["tools"][0]["annotations"];
    assert_eq!(a["readOnlyHint"], false);
    assert_eq!(a["destructiveHint"], true);
    assert_eq!(a["openWorldHint"], true);
}

// ── tools/call ──────────────────────────────────────────────────────────

#[tokio::test]
async fn calling_an_unknown_tool_is_invalid_params() {
    let r = call(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}})).await;
    assert_eq!(r["error"]["code"], -32602);
}

#[tokio::test]
async fn calling_a_known_tool_returns_a_content_array() {
    let r = call(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "system_time", "arguments": {}}})).await;
    let content = r["result"]["content"].as_array().expect("content array");
    assert_eq!(content[0]["type"], "text");
    assert!(content[0]["text"].is_string());
}

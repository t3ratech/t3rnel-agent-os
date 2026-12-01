//! MCP Server — expose T3rnel tools via the Model Context Protocol.
//!
//! Implements the server-side MCP protocol so external MCP clients
//! (Claude Desktop, VS Code, etc.) can use T3rnel's built-in tools.
//!
//! This module provides a reusable handler function — the CLI team
//! wires it into a stdio transport.

use serde_json::json;
use t3rnel_types::tool::ToolDefinition;

/// MCP protocol version floor this server answers with.
const PROTOCOL_VERSION: &str = "2024-11-05";
/// Newest MCP revision this server implements; `initialize` negotiates up to it.
const MAX_PROTOCOL_VERSION: &str = "2025-06-18";

/// Conservative tool hints derived from the tool name. `ToolDefinition` carries
/// no annotation field, so the hints are inferred: read verbs are read-only and
/// idempotent, destructive verbs are flagged, and anything that can reach the
/// network is marked open-world. Unknown names get the safe middle ground.
fn tool_annotations(name: &str) -> serde_json::Value {
    let lower = name.to_ascii_lowercase();
    let read_only = ["read", "get", "list", "search", "fetch", "find", "query", "status", "health", "describe", "show", "view"]
        .iter()
        .any(|v| lower.contains(v));
    let destructive = ["delete", "remove", "drop", "write", "send", "pay", "charge", "transfer", "execute", "run", "submit", "create", "update", "set", "post", "put", "patch", "kill", "stop", "close", "open", "navigate", "click", "type", "fill", "screenshot", "record"]
        .iter()
        .any(|v| lower.contains(v));
    let open_world = ["web", "http", "fetch", "search", "browse", "url", "net", "api", "remote", "download", "upload"]
        .iter()
        .any(|v| lower.contains(v));
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": !read_only && destructive,
        "idempotentHint": read_only || lower.starts_with("get") || lower.starts_with("list") || lower.starts_with("search"),
        "openWorldHint": open_world || !read_only,
    })
}

/// Handle an incoming MCP JSON-RPC request and return a response.
///
/// This is a stateless handler that can be called from any transport
/// (stdio, HTTP, etc.). The caller provides the available tool definitions.
pub async fn handle_mcp_request(
    request: &serde_json::Value,
    tools: &[ToolDefinition],
) -> serde_json::Value {
    let method = request["method"].as_str().unwrap_or("");
    let id = request.get("id").cloned();

    match method {
        "initialize" => {
            // Negotiate the protocol: echo the client's version when it is one we
            // implement, cap at the newest we support, floor at 2024-11-05.
            let requested = request["params"]["protocolVersion"].as_str().unwrap_or(PROTOCOL_VERSION);
            let protocol_version = if requested >= MAX_PROTOCOL_VERSION {
                MAX_PROTOCOL_VERSION
            } else if requested >= PROTOCOL_VERSION {
                requested
            } else {
                PROTOCOL_VERSION
            };
            make_response(
                id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "t3rnel",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "notifications/initialized" => {
            // Notification — no response needed
            json!(null)
        }
        "tools/list" => {
            let tool_list: Vec<serde_json::Value> = tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.input_schema,
                        "annotations": tool_annotations(&t.name),
                    })
                })
                .collect();

            make_response(id, json!({ "tools": tool_list }))
        }
        "tools/call" => {
            let tool_name = request["params"]["name"].as_str().unwrap_or("");
            let _arguments = request["params"]
                .get("arguments")
                .cloned()
                .unwrap_or(json!({}));

            // Verify the tool exists
            if !tools.iter().any(|t| t.name == tool_name) {
                return make_error(id, -32602, &format!("Unknown tool: {tool_name}"));
            }

            // Tool execution is delegated to the caller (kernel/CLI).
            // This handler just validates the request format.
            // In a full implementation, the caller would wire this to execute_tool().
            make_response(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("Tool '{tool_name}' is available. Execution must be wired by the host.")
                    }]
                }),
            )
        }
        _ => make_error(id, -32601, &format!("Method not found: {method}")),
    }
}

/// Build a JSON-RPC 2.0 success response.
fn make_response(id: Option<serde_json::Value>, result: serde_json::Value) -> serde_json::Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

/// Build a JSON-RPC 2.0 error response.
fn make_error(id: Option<serde_json::Value>, code: i64, message: &str) -> serde_json::Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tools() -> Vec<ToolDefinition> {
        vec![
            ToolDefinition {
                name: "file_read".to_string(),
                description: "Read a file".to_string(),
                input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            },
            ToolDefinition {
                name: "web_fetch".to_string(),
                description: "Fetch a URL".to_string(),
                input_schema: json!({"type": "object"}),
            },
        ]
    }

    #[tokio::test]
    async fn test_mcp_server_tools_list() {
        let tools = test_tools();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
        });

        let response = handle_mcp_request(&request, &tools).await;
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 1);

        let tool_list = response["result"]["tools"].as_array().unwrap();
        assert_eq!(tool_list.len(), 2);
        assert_eq!(tool_list[0]["name"], "file_read");
        assert_eq!(tool_list[1]["name"], "web_fetch");
    }

    #[tokio::test]
    async fn test_mcp_server_unknown_method() {
        let tools = test_tools();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "nonexistent/method",
        });

        let response = handle_mcp_request(&request, &tools).await;
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 5);
        assert_eq!(response["error"]["code"], -32601);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not found"));
    }

    #[tokio::test]
    async fn test_mcp_server_initialize() {
        let tools = test_tools();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test"}
            }
        });

        let response = handle_mcp_request(&request, &tools).await;
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(response["result"]["serverInfo"]["name"]
            .as_str()
            .unwrap()
            .contains("t3rnel"));
    }
}

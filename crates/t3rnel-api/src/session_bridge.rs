//! Persistent client for the `t3rnel-session` (`mcp-session-bridge`) stdio MCP server.
//!
//! Used as the primary fallback when `/api/agents/:id/browser/tool` has no direct
//! Chrome WebExtension WebSocket connected to the daemon. `mcp-session-bridge`
//! runs in `auto` mode: if the T3rnel Browser extension is paired with it, calls
//! execute against the user's real browser session; otherwise it lazily launches
//! and reuses packaged Chrome (`/opt/google/chrome/chrome`) over CDP.

use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const PACKAGED_CHROME_FALLBACK: &str = "/opt/google/chrome/chrome";
const BREW_BRIDGE_BIN: &str = "/home/linuxbrew/.linuxbrew/bin/mcp-session-bridge";
const REPO_BRIDGE_REL: &str = "products/mcp/t3rnel-browser-intelligence/src/server.js";

static SESSION_BRIDGE: LazyLock<Mutex<Option<BridgeProcess>>> = LazyLock::new(|| Mutex::new(None));

struct BridgeProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

enum BridgeLaunch {
    NodeScript(PathBuf),
    Binary(PathBuf),
}

fn resolve_bridge_launch() -> Option<BridgeLaunch> {
    if let Ok(raw) = std::env::var("T3RNEL_SESSION_BRIDGE") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if path.extension().and_then(|e| e.to_str()) == Some("js") {
                return Some(BridgeLaunch::NodeScript(path));
            }
            return Some(BridgeLaunch::Binary(path));
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        let candidate = cwd.join(REPO_BRIDGE_REL);
        if candidate.is_file() {
            return Some(BridgeLaunch::NodeScript(candidate));
        }
    }

    let brew_bin = Path::new(BREW_BRIDGE_BIN);
    if brew_bin.exists() {
        return Some(BridgeLaunch::Binary(brew_bin.to_path_buf()));
    }

    Some(BridgeLaunch::Binary(PathBuf::from("mcp-session-bridge")))
}

fn packaged_browser_override() -> Option<String> {
    if let Ok(v) = std::env::var("T3RNEL_SESSION_BROWSER") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if Path::new(PACKAGED_CHROME_FALLBACK).exists() {
        return Some(PACKAGED_CHROME_FALLBACK.to_string());
    }
    None
}

fn build_command(launch: &BridgeLaunch) -> Command {
    let mut cmd = match launch {
        BridgeLaunch::NodeScript(script) => {
            let mut c = Command::new("node");
            c.arg(script);
            c
        }
        BridgeLaunch::Binary(bin) => Command::new(bin),
    };
    if std::env::var_os("T3RNEL_SESSION_MODE").is_none() {
        cmd.env("T3RNEL_SESSION_MODE", "auto");
    }
    if let Some(browser) = packaged_browser_override() {
        cmd.env("T3RNEL_SESSION_BROWSER", browser);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

impl BridgeProcess {
    async fn spawn() -> Result<Self, String> {
        let launch =
            resolve_bridge_launch().ok_or_else(|| "No t3rnel-session bridge found".to_string())?;
        let mut cmd = build_command(&launch);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn t3rnel-session bridge: {e}"))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "t3rnel-session bridge missing stdin pipe".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "t3rnel-session bridge missing stdout pipe".to_string())?;
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if !line.trim().is_empty() {
                        debug!(target: "t3rnel_session_bridge", "{line}");
                    }
                }
            });
        }

        let mut proc = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        };

        proc.initialize().await?;
        info!("t3rnel-session bridge auto-launched and initialized");
        Ok(proc)
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn rpc_call(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line =
            serde_json::to_string(&payload).map_err(|e| format!("serialize MCP request: {e}"))?;
        line.push('\n');

        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("write to t3rnel-session stdin: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush t3rnel-session stdin: {e}"))?;

        let read_fut = async {
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = self
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|e| format!("read from t3rnel-session stdout: {e}"))?;
                if n == 0 {
                    return Err("t3rnel-session bridge closed stdout unexpectedly".to_string());
                }
                let trimmed = buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let msg: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(line = %trimmed, error = %e, "ignoring non-JSON line from t3rnel-session");
                        continue;
                    }
                };
                if msg.get("id").and_then(|v| v.as_u64()) != Some(id) {
                    continue;
                }
                if let Some(err) = msg.get("error") {
                    let message = err
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("t3rnel-session tool error");
                    return Err(message.to_string());
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        };

        tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| format!("t3rnel-session timed out after {}ms", timeout.as_millis()))?
    }

    async fn notify(&mut self, method: &str) -> Result<(), String> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        let mut line = serde_json::to_string(&payload)
            .map_err(|e| format!("serialize MCP notification: {e}"))?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("write notification to t3rnel-session stdin: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush notification to t3rnel-session stdin: {e}"))?;
        Ok(())
    }

    async fn initialize(&mut self) -> Result<(), String> {
        let _ = self
            .rpc_call(
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "t3rnel-daemon",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
                Duration::from_secs(15),
            )
            .await?;
        self.notify("notifications/initialized").await
    }
}

fn extract_tab_id(obj: &Map<String, Value>) -> Option<Value> {
    obj.get("tabId")
        .or_else(|| obj.get("tab_id"))
        .and_then(|v| v.as_i64())
        .map(Value::from)
}

fn copy_allowed(obj: &Map<String, Value>, allowed: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for key in allowed {
        if *key == "tabId" {
            if let Some(tid) = extract_tab_id(obj) {
                out.insert("tabId".to_string(), tid);
            }
        } else if let Some(val) = obj.get(*key) {
            if !val.is_null() {
                out.insert((*key).to_string(), val.clone());
            }
        }
    }
    out
}

/// Map a daemon `browser_*` tool + JSON args to `(session_*, validated_args)`.
///
/// `mcp-session-bridge` validates args with `additionalProperties: false`, so
/// unrecognized convenience keys (`tab_id`, `expression`, `timeout`, `new_tab`)
/// must be canonicalized before calling `tools/call`.
pub(crate) fn map_browser_tool(tool: &str, args: &Value) -> Option<(String, Value)> {
    let empty = Map::new();
    let obj = args.as_object().unwrap_or(&empty);

    match tool {
        // Not implemented by t3rnel-session's extension/standalone schema.
        "browser_close" | "browser_switch_tab_url" => None,
        "browser_health" => Some(("session_health".to_string(), json!({}))),
        "browser_list_tabs" => Some(("session_list_tabs".to_string(), json!({}))),
        "browser_navigate" => {
            let mut out = copy_allowed(obj, &["url", "tabId", "newTab", "background"]);
            if !out.contains_key("newTab") {
                if let Some(v) = obj.get("new_tab").and_then(|v| v.as_bool()) {
                    out.insert("newTab".to_string(), Value::Bool(v));
                }
            }
            Some(("session_navigate".to_string(), Value::Object(out)))
        }
        "browser_snapshot" => {
            let out = copy_allowed(obj, &["tabId", "format"]);
            Some(("session_snapshot".to_string(), Value::Object(out)))
        }
        "browser_read_page" => {
            let out = copy_allowed(obj, &["tabId"]);
            Some(("session_read_page".to_string(), Value::Object(out)))
        }
        "browser_click" => {
            let out = copy_allowed(obj, &["selector", "ref", "tabId"]);
            Some(("session_click".to_string(), Value::Object(out)))
        }
        "browser_fill" => {
            let out = copy_allowed(obj, &["selector", "ref", "value", "tabId"]);
            Some(("session_fill".to_string(), Value::Object(out)))
        }
        "browser_type" => {
            let out = copy_allowed(obj, &["selector", "ref", "text", "tabId"]);
            Some(("session_type".to_string(), Value::Object(out)))
        }
        "browser_select" => {
            let out = copy_allowed(obj, &["selector", "ref", "value", "text", "index", "tabId"]);
            Some(("session_select".to_string(), Value::Object(out)))
        }
        "browser_press" => {
            let out = copy_allowed(obj, &["key", "selector", "ref", "tabId"]);
            Some(("session_press".to_string(), Value::Object(out)))
        }
        "browser_evaluate" | "browser_run_js" => {
            let mut out = copy_allowed(obj, &["code", "tabId"]);
            if !out.contains_key("code") {
                if let Some(code) = obj
                    .get("expression")
                    .or_else(|| obj.get("script"))
                    .or_else(|| obj.get("js"))
                    .and_then(|v| v.as_str())
                {
                    out.insert("code".to_string(), Value::String(code.to_string()));
                }
            }
            Some(("session_evaluate".to_string(), Value::Object(out)))
        }
        "browser_screenshot" => {
            let out = copy_allowed(obj, &["format", "quality", "windowId", "tabId"]);
            Some(("session_screenshot".to_string(), Value::Object(out)))
        }
        "browser_wait" => {
            let mut out = copy_allowed(obj, &["condition", "value", "timeoutMs", "tabId"]);
            if !out.contains_key("timeoutMs") {
                if let Some(ms) = obj
                    .get("timeout_ms")
                    .or_else(|| obj.get("timeout"))
                    .and_then(|v| v.as_i64())
                {
                    out.insert("timeoutMs".to_string(), json!(ms));
                }
            }
            Some(("session_wait".to_string(), Value::Object(out)))
        }
        "browser_webmcp_list" => {
            let out = copy_allowed(obj, &["tabId"]);
            Some(("session_webmcp_list".to_string(), Value::Object(out)))
        }
        "browser_webmcp_call" => {
            let out = copy_allowed(obj, &["name", "arguments", "tabId"]);
            Some(("session_webmcp_call".to_string(), Value::Object(out)))
        }
        "browser_read_url" => {
            let out = copy_allowed(obj, &["url", "outline", "filter", "llmsTxt", "maxChars"]);
            Some(("session_read_url".to_string(), Value::Object(out)))
        }
        other if other.starts_with("browser_") => {
            let suffix = &other["browser_".len()..];
            let mut out = obj.clone();
            if let Some(tid) = out.remove("tab_id") {
                out.entry("tabId".to_string()).or_insert(tid);
            }
            Some((format!("session_{suffix}"), Value::Object(out)))
        }
        other if other.starts_with("session_") => {
            Some((other.to_string(), Value::Object(obj.clone())))
        }
        _ => None,
    }
}

fn extract_mcp_result(result: Value) -> Result<Value, String> {
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let text = result
        .get("content")
        .and_then(|c| c.as_array())
        .and_then(|arr| {
            arr.iter()
                .find_map(|item| item.get("text").and_then(|t| t.as_str()))
        });

    if is_error {
        return Err(text.unwrap_or("t3rnel-session returned tool error").to_string());
    }

    if let Some(structured) = result.get("structuredContent") {
        if !structured.is_null() {
            return Ok(structured.clone());
        }
    }

    if let Some(t) = text {
        if let Ok(parsed) = serde_json::from_str::<Value>(t) {
            return Ok(parsed);
        }
        return Ok(json!({ "text": t }));
    }

    Ok(result)
}

/// Execute one `browser_*` tool via the shared `t3rnel-session` MCP bridge,
/// auto-launching it on first use and reusing it across requests.
///
/// Returns `None` if the tool is outside the `browser_*`/`session_*` surface.
pub async fn execute_browser_tool(
    tool: &str,
    args: &Value,
    timeout: Duration,
) -> Option<Result<Value, String>> {
    let (session_tool, mapped_args) = map_browser_tool(tool, args)?;
    let mut guard = SESSION_BRIDGE.lock().await;

    let need_spawn = match guard.as_mut() {
        Some(proc) => !proc.is_alive(),
        None => true,
    };
    if need_spawn {
        if let Some(mut old) = guard.take() {
            let _ = old.child.kill().await;
        }
        match BridgeProcess::spawn().await {
            Ok(proc) => {
                *guard = Some(proc);
            }
            Err(e) => return Some(Err(e)),
        }
    }

    let proc = guard.as_mut().expect("bridge initialized above");
    // Give the bridge slightly more than standalone CDP launch headroom on cold boot.
    let call_timeout = timeout.max(Duration::from_secs(45));
    let rpc = proc
        .rpc_call(
            "tools/call",
            json!({
                "name": session_tool,
                "arguments": mapped_args,
            }),
            call_timeout,
        )
        .await;

    match rpc {
        Ok(res) => Some(extract_mcp_result(res)),
        Err(err) => {
            // If stdout/stdin broke or timed out mid-frame, drop so next call respawns cleanly.
            if err.contains("stdout") || err.contains("stdin") || err.contains("timed out") {
                warn!(error = %err, "resetting t3rnel-session bridge process after transport failure");
                if let Some(mut old) = guard.take() {
                    let _ = old.child.kill().await;
                }
            }
            Some(Err(err))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_browser_evaluate_and_wait_args() {
        let (name, args) = map_browser_tool(
            "browser_evaluate",
            &json!({"expression": "document.title", "tab_id": 2}),
        )
        .unwrap();
        assert_eq!(name, "session_evaluate");
        assert_eq!(args["code"], "document.title");
        assert_eq!(args["tabId"], 2);

        let (wait_name, wait_args) = map_browser_tool(
            "browser_wait",
            &json!({"condition": "url", "value": "ok", "timeout": 5000}),
        )
        .unwrap();
        assert_eq!(wait_name, "session_wait");
        assert_eq!(wait_args["timeoutMs"], 5000);
    }

    #[test]
    fn maps_browser_health_to_empty_args() {
        let (name, args) =
            map_browser_tool("browser_health", &json!({"extra": "ignored"})).unwrap();
        assert_eq!(name, "session_health");
        assert_eq!(args, json!({}));
    }
}

//! Conversations core REST surface (comms spec §16 step 3):
//! `POST /api/conversations/notify` is the single door every producer uses
//! to emit an [`Envelope`] into the pipeline. The service itself lives in
//! `t3rnel-conversations`; this module wires it to the kernel, the channel
//! adapters (via `send_channel_message`) and the Slack directory.
//!
//! Secrets stay in the vault/env chain — this module resolves the Slack
//! bot token through `kernel.resolve_credential` exactly like the channel
//! bridge does, and hands it to `SlackDirectory` for channel management.

use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use dashmap::DashMap;
use serde::Deserialize;
use t3rnel_conversations::{
    ChannelSender, ConversationsService, DataClass, Envelope, Link, PayloadRef, SendError,
    Severity, Source, Trust,
};
use t3rnel_kernel::kernel::T3rnelKernel;
use t3rnel_runtime::kernel_handle::KernelHandle;
use t3rnel_channels::directory::ChannelDirectory;
use tracing::warn;

/// Shared state for the conversations-core router.
#[derive(Clone)]
pub struct ConversationsCoreState {
    pub service: Arc<ConversationsService>,
    pub ledger: Arc<t3rnel_conversations::ChannelLedger>,
    pub kernel: Arc<T3rnelKernel>,
}

/// [`ChannelSender`] over the kernel's channel bridge: `deliver` maps
/// `platform:target` onto `send_channel_message`. `#name` targets on Slack
/// are resolved to remote ids through the directory + a name cache (§5.3).
struct KernelChannelSender {
    kernel: Arc<T3rnelKernel>,
    /// Slack channel name → remote id cache.
    name_cache: DashMap<String, String>,
    /// Lazily-built Slack directory (needs the bot token).
    slack_directory: tokio::sync::OnceCell<
        Option<Arc<t3rnel_channels::slack_directory::SlackDirectory>>,
    >,
}

#[async_trait::async_trait]
impl ChannelSender for KernelChannelSender {
    async fn deliver(
        &self,
        platform: &str,
        target: &str,
        text: &str,
        thread_key: Option<&str>,
    ) -> Result<String, SendError> {
        let recipient = if platform == "slack" && target.starts_with('#') {
            self.resolve_slack_channel(&target[1..]).await?
        } else {
            target.to_string()
        };
        self.kernel
            .send_channel_message(platform, &recipient, text, thread_key)
            .await
            .map_err(|e| {
                // Heuristic: unknown channel/auth errors are permanent;
                // transport and rate-limit errors are retryable.
                let permanent = e.contains("not found")
                    || e.contains("unknown channel")
                    || e.contains("channel_not_found")
                    || e.contains("not_in_channel")
                    || e.contains("invalid_auth")
                    || e.contains("account_inactive");
                if permanent {
                    SendError::permanent(e)
                } else {
                    SendError::retryable(e, None)
                }
            })
    }
}

impl KernelChannelSender {
    /// Resolve `#name` → Slack channel id via directory list + cache.
    async fn resolve_slack_channel(&self, name: &str) -> Result<String, SendError> {
        if let Some(id) = self.name_cache.get(name) {
            return Ok(id.clone());
        }
        let Some(dir) = self.slack_directory().await else {
            // No directory available — pass the name through; the adapter
            // may still resolve it, otherwise the outbox records the failure.
            return Ok(format!("#{name}"));
        };
        match dir.list_channels().await {
            Ok(channels) => {
                if let Some(c) = channels.iter().find(|c| c.name == name && !c.is_archived) {
                    self.name_cache.insert(name.to_string(), c.id.clone());
                    return Ok(c.id.clone());
                }
                Err(SendError::permanent(format!(
                    "slack channel '#{name}' not found"
                )))
            }
            Err(e) => Err(SendError::retryable(
                format!("slack directory list: {e}"),
                None,
            )),
        }
    }

    async fn slack_directory(
        &self,
    ) -> Option<Arc<t3rnel_channels::slack_directory::SlackDirectory>> {
        self.slack_directory
            .get_or_init(|| async {
                build_slack_directory(&self.kernel).await
            })
            .await
            .clone()
    }
}

/// Build a Slack directory from the kernel's credential chain (vault →
/// dotenv → env), same resolution the channel bridge uses.
async fn build_slack_directory(
    kernel: &Arc<T3rnelKernel>,
) -> Option<Arc<t3rnel_channels::slack_directory::SlackDirectory>> {
    let slack = kernel.config.channels.slack.as_ref()?;
    let token = kernel
        .resolve_credential(&slack.bot_token_env)
        .filter(|t| !t.is_empty())?;
    Some(Arc::new(
        t3rnel_channels::slack_directory::SlackDirectory::new(token),
    ))
}

/// Build the conversations-core service at daemon start. Returns None when
/// the store cannot be opened (non-fatal — the rest of the daemon keeps
/// working).
pub fn build_conversations_core(
    kernel: &Arc<T3rnelKernel>,
) -> Option<ConversationsCoreState> {
    let db_path = kernel
        .config
        .home_dir
        .join("conversations")
        .join("conversations.db");

    let sender: Arc<dyn ChannelSender> = Arc::new(KernelChannelSender {
        kernel: kernel.clone(),
        name_cache: DashMap::new(),
        slack_directory: tokio::sync::OnceCell::new(),
    });

    let service = match ConversationsService::open(
        &db_path,
        &kernel.config.conversations,
        sender,
    ) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            warn!(error=%e, path=%db_path.display(), "conversations core: failed to open store");
            return None;
        }
    };
    let ledger = match t3rnel_conversations::ChannelLedger::open(&db_path) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            warn!(error=%e, "conversations core: ledger open failed");
            return None;
        }
    };

    Some(ConversationsCoreState {
        service,
        ledger,
        kernel: kernel.clone(),
    })
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// POST /api/conversations/emit — emit an envelope into the pipeline.
/// (`/api/conversations/notify` is already owned by the §18 notification
/// fan-out; the envelope pipeline uses `emit`.)
///
/// Body mirrors [`Envelope`] minus server-stamped fields (id, schema,
/// created_at). `source` accepts "core", "plugin:<id>", "agent:<key>",
/// "telemetry:<unit>" or an object `{"type": ..., "id": ...}`.
#[derive(Debug, Deserialize)]
pub struct NotifyRequest {
    #[serde(default = "default_source")]
    pub source: serde_json::Value,
    pub kind: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub data_class: Option<String>,
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub thread_key: Option<String>,
    #[serde(default)]
    pub payload_ref: Option<PayloadRef>,
}

fn default_source() -> serde_json::Value {
    serde_json::json!("core")
}

fn parse_source(v: &serde_json::Value) -> Source {
    match v {
        serde_json::Value::String(s) => {
            if let Some(rest) = s.strip_prefix("plugin:") {
                Source::Plugin(rest.to_string())
            } else if let Some(rest) = s.strip_prefix("agent:") {
                Source::Agent(rest.to_string())
            } else if let Some(rest) = s.strip_prefix("telemetry:") {
                Source::Telemetry(rest.to_string())
            } else {
                Source::Core
            }
        }
        serde_json::Value::Object(map) => {
            let kind = map.get("type").and_then(|t| t.as_str()).unwrap_or("core");
            let id = map.get("id").and_then(|t| t.as_str()).unwrap_or("");
            match kind {
                "plugin" => Source::Plugin(id.to_string()),
                "agent" => Source::Agent(id.to_string()),
                "telemetry" => Source::Telemetry(id.to_string()),
                _ => Source::Core,
            }
        }
        _ => Source::Core,
    }
}

pub async fn notify(
    State(state): State<ConversationsCoreState>,
    Json(req): Json<NotifyRequest>,
) -> impl IntoResponse {
    let mut env = Envelope::new(parse_source(&req.source), req.kind.clone());
    env.severity = req
        .severity
        .as_deref()
        .and_then(Severity::parse)
        .unwrap_or(Severity::Info);
    env.title = req.title.unwrap_or_default();
    env.body = req.body.unwrap_or_default();
    env.links = req.links;
    if let Some(dc) = req.data_class.as_deref().and_then(DataClass::parse) {
        env.data_class = dc;
    }
    env.trust = match req.trust.as_deref() {
        Some("untrusted") => Trust::Untrusted,
        Some("core") | Some("core_authored") => Trust::CoreAuthored,
        _ => Trust::PluginAuthored,
    };
    env.thread_key = req.thread_key;
    env.payload_ref = req.payload_ref;

    let out = state.service.emit(env).await;
    (StatusCode::OK, Json(serde_json::json!(out)))
}

/// GET /api/conversations/outbox — outbox state counts + recent audit tail.
pub async fn outbox_status(
    State(state): State<ConversationsCoreState>,
) -> impl IntoResponse {
    Json(serde_json::json!({
        "outbox": state.service.outbox_counts(),
        "audit_tail": state.service.audit_tail(50),
    }))
}

/// GET /api/conversations/audit?limit=N — recent pipeline audit records.
pub async fn audit(
    State(state): State<ConversationsCoreState>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let limit = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100)
        .min(1000);
    Json(serde_json::json!({ "records": state.service.audit_tail(limit) }))
}

/// POST /api/conversations/reconcile — run one directory reconcile pass for
/// every provider that has a ChannelDirectory (currently Slack only).
/// Desired state comes from `[conversations.channels]`.
pub async fn reconcile(
    State(state): State<ConversationsCoreState>,
) -> impl IntoResponse {
    let desired: Vec<t3rnel_types::config::DesiredChannel> = state
        .kernel
        .config
        .conversations
        .channels
        .iter()
        .map(|(k, d)| {
            let mut d = d.clone();
            if d.spec_key.is_none() {
                d.spec_key = Some(k.clone());
            }
            d
        })
        .collect();
    let mut results = Vec::new();

    if let Some(dir) = build_slack_directory(&state.kernel).await {
        let rec = t3rnel_conversations::Reconciler {
            provider_name: "slack",
            directory: dir.as_ref(),
            ledger: state.ledger.as_ref(),
            dry_run: false,
        };
        let actions = rec.reconcile(&desired).await;
        results.push(serde_json::json!({
            "provider": "slack",
            "actions": actions.iter().map(|a| serde_json::json!({
                "spec_key": a.spec_key, "name": a.name, "action": a.action,
                "remote_id": a.remote_id, "detail": a.detail,
            })).collect::<Vec<_>>(),
        }));
    } else {
        results.push(serde_json::json!({
            "provider": "slack",
            "actions": [],
            "note": "no slack bot token resolved — directory unavailable",
        }));
    }

    Json(serde_json::json!({ "desired": desired.len(), "results": results }))
}

/// Build the axum router. Mounted with the same middleware stack as the
/// other admin routers in `server.rs`.
pub fn router(state: ConversationsCoreState) -> Router {
    Router::new()
        .route("/api/conversations/emit", post(notify))
        .route("/api/conversations/outbox", get(outbox_status))
        .route("/api/conversations/audit", get(audit))
        .route("/api/conversations/reconcile", post(reconcile))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_source_variants() {
        assert!(matches!(parse_source(&serde_json::json!("core")), Source::Core));
        assert!(matches!(
            parse_source(&serde_json::json!("plugin:org.t3rnel.social")),
            Source::Plugin(p) if p == "org.t3rnel.social"
        ));
        assert!(matches!(
            parse_source(&serde_json::json!({"type":"agent","id":"triage"})),
            Source::Agent(a) if a == "triage"
        ));
    }
}

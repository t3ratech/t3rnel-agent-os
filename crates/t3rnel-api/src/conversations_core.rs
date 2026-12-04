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

/// Emit a daemon-lifecycle envelope (`core.*`) into the pipeline. Used for
/// boot/shutdown/reload events that land in the `#t3rnel` core channel.
/// Best-effort: delivery failures stay in the durable outbox.
pub async fn emit_lifecycle(
    service: &Arc<ConversationsService>,
    kind: &str,
    title: &str,
    body: &str,
    severity: Severity,
) {
    let mut env = Envelope::new(Source::Core, kind.to_string());
    env.title = title.chars().take(120).collect();
    env.body = body.to_string();
    env.severity = severity;
    env.trust = Trust::CoreAuthored;
    env.data_class = DataClass::Personal;
    let _ = service.emit(env).await;
}

/// [`ChannelSender`] over the kernel's channel bridge: `deliver` maps
/// `platform:target` onto `send_channel_message`. `#name` targets on Slack
/// are resolved to remote ids through the directory + a name cache (§5.3).
pub(crate) struct KernelChannelSender {
    kernel: Arc<T3rnelKernel>,
    /// Slack channel name → remote id cache.
    name_cache: DashMap<String, String>,
    /// Lazily-built Slack directory (needs the bot token).
    slack_directory: tokio::sync::OnceCell<
        Option<Arc<t3rnel_channels::slack_directory::SlackDirectory>>,
    >,
}

impl KernelChannelSender {
    pub(crate) fn new(kernel: Arc<T3rnelKernel>) -> Self {
        Self {
            kernel,
            name_cache: DashMap::new(),
            slack_directory: tokio::sync::OnceCell::new(),
        }
    }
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
        if platform == "whatsapp" {
            return self.deliver_whatsapp(target, text).await;
        }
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
                let permanent = is_permanent_slack_error(&e);
                if permanent {
                    SendError::permanent(e)
                } else {
                    SendError::retryable(e, None)
                }
            })
    }
}

/// How much of the post an approval ask carries. Large enough for the longest
/// post any platform here allows (LinkedIn, 3,000 characters).
pub(crate) const PUBLISH_SUMMARY_MAX_CHARS: usize = 3500;

/// Whether a Slack delivery error can never succeed on retry. An adapter that
/// is not connected (its auth check could not reach slack.com) answers
/// "Channel 'slack' not found. Available channels: []": that is an outage, not
/// a missing channel, and treating it as permanent dropped the whole digest.
pub(crate) fn is_permanent_slack_error(e: &str) -> bool {
    if e.contains("Available channels: []") {
        return false;
    }
    e.contains("not found")
        || e.contains("unknown channel")
        || e.contains("channel_not_found")
        || e.contains("not_in_channel")
        || e.contains("invalid_auth")
        || e.contains("account_inactive")
}

/// Every number the operator reads WhatsApp on: the owner and the "also
/// notify" handset(s), comma- or semicolon-separated, trimmed, deduplicated
/// (digits only, so `+263…` and `263…` are one number), order kept.
pub(crate) fn operator_recipients(owner: Option<&str>, also: Option<&str>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for raw in [owner, also].into_iter().flatten() {
        for part in raw.split([',', ';']) {
            let part = part.trim();
            let digits: String = part.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() || !seen.insert(digits) {
                continue;
            }
            out.push(part.to_string());
        }
    }
    out
}

impl KernelChannelSender {
    /// WhatsApp delivery via the local gateway (`whatsapp-gateway` on :3009).
    /// Target "operator"/"owner"/"" posts to `/notify` (gateway resolves the
    /// owner JID itself); anything else is treated as a phone/JID and sent
    /// through `/message/send`. Same trust boundary the Python producers use.
    async fn deliver_whatsapp(&self, target: &str, text: &str) -> Result<String, SendError> {
        let gateway = std::env::var("WHATSAPP_WEB_GATEWAY_URL")
            .ok()
            .filter(|u| !u.is_empty())
            .or_else(|| {
                std::env::var("T3RNEL_WHATSAPP_GATEWAY")
                    .ok()
                    .filter(|u| !u.is_empty())
            })
            .unwrap_or_else(|| "http://127.0.0.1:3009".to_string());
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| SendError::retryable(format!("whatsapp client: {e}"), None))?;
        let operator = matches!(target, "" | "operator" | "owner");
        let recipients: Vec<String> = if operator {
            let owner = self.kernel.resolve_credential("T3RNEL_WHATSAPP_OWNER");
            let also = self.kernel.resolve_credential("T3RNEL_WHATSAPP_ALSO_NOTIFY");
            operator_recipients(owner.as_deref(), also.as_deref())
        } else {
            vec![target.to_string()]
        };
        let base = gateway.trim_end_matches('/').to_string();
        // No operator number configured: the gateway resolves its own owner.
        let sends: Vec<(&str, serde_json::Value, String)> = if recipients.is_empty() {
            vec![("/notify", serde_json::json!({ "text": text }), "operator".into())]
        } else {
            recipients
                .iter()
                .map(|to| {
                    (
                        "/message/send",
                        serde_json::json!({ "to": to, "text": text }),
                        to.clone(),
                    )
                })
                .collect()
        };
        let mut delivered = 0usize;
        let mut last_err: Option<SendError> = None;
        for (path, body, to) in sends {
            match client.post(format!("{base}{path}")).json(&body).send().await {
                Err(e) => {
                    last_err = Some(SendError::retryable(
                        format!("whatsapp gateway unreachable ({to}): {e}"),
                        None,
                    ));
                }
                Ok(resp) if resp.status().is_success() => delivered += 1,
                Ok(resp) => {
                    let status = resp.status();
                    let detail = resp.text().await.unwrap_or_default();
                    let msg = format!(
                        "whatsapp gateway HTTP {status} ({to}): {}",
                        &detail[..detail.len().min(200)]
                    );
                    last_err = Some(if status.is_client_error() {
                        SendError::permanent(msg)
                    } else {
                        SendError::retryable(msg, None)
                    });
                }
            }
        }
        // One handset reached is a delivery: retrying would send the message
        // twice to the handset that already has it.
        if delivered > 0 {
            Ok(format!(
                "whatsapp:{target} to={delivered} ts={}",
                chrono::Utc::now().timestamp()
            ))
        } else {
            Err(last_err.unwrap_or_else(|| {
                SendError::retryable("whatsapp: nothing to send".to_string(), None)
            }))
        }
    }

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
    let mut desired: Vec<t3rnel_types::config::DesiredChannel> = state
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

    // Lazy agent channels (comms spec §5.7/§16 step 7): an agent gets a
    // private `agent-<slug>` channel once it has EVER done real work —
    // i.e. has at least one row in `usage_events`. Registry `last_active`
    // is useless here: it is reset to boot time for every restored agent,
    // so it would provision channels for registered shells that never ran.
    // Terminated agents are skipped (`.terminated` tombstone → registry
    // state). `channel_min_activity_days` > 0 enables the feature.
    let min_days = state.kernel.config.conversations.agents.channel_min_activity_days;
    if min_days > 0 {
        let worked: std::collections::HashSet<String> = {
            let db = state
                .kernel
                .config
                .home_dir
                .join("data")
                .join("t3rnel.db");
            rusqlite::Connection::open_with_flags(
                &db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .ok()
            .and_then(|c| {
                c.prepare("SELECT DISTINCT agent_id FROM usage_events")
                    .ok()
                    .and_then(|mut s| {
                        s.query_map([], |r| r.get::<_, String>(0))
                            .ok()
                            .map(|rows| {
                                rows.flatten().collect::<std::collections::HashSet<String>>()
                            })
                    })
            })
            .unwrap_or_default()
        };
        let owner_ids: Vec<String> = state
            .kernel
            .config
            .conversations
            .operators
            .get("slack")
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let mut existing: std::collections::HashSet<String> =
            desired.iter().map(|d| d.name.clone()).collect();
        for entry in state.kernel.registry.list() {
            if entry.state == t3rnel_types::agent::AgentState::Terminated
                || !worked.contains(&entry.id.0.to_string())
            {
                continue;
            }
            let slug = entry
                .name
                .to_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
                .split('-')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("-");
            if slug.is_empty() || existing.contains(&format!("agent-{slug}")) {
                continue;
            }
            existing.insert(format!("agent-{slug}"));
            desired.push(t3rnel_types::config::DesiredChannel {
                spec_key: Some(format!("agent.{slug}")),
                name: format!("agent-{slug}"),
                kind: "channel".to_string(),
                visibility: t3rnel_types::config::ChannelVisibility::Private,
                purpose: format!("Agent {} activity", entry.name),
                auto_join: true,
                namespace: None,
                members: owner_ids.clone(),
            });
        }
    }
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

/// [`t3rnel_runtime::plugin_grpc::CommsEmitPort`] over the envelope
/// pipeline — lets a plugin's `notify.send` reach Slack/digests through
/// routes. The plugin picks neither destination nor identity (comms §9).
pub struct PluginCommsEmit {
    service: Arc<ConversationsService>,
    kernel: Arc<T3rnelKernel>,
}

impl PluginCommsEmit {
    pub fn new(service: Arc<ConversationsService>, kernel: Arc<T3rnelKernel>) -> Self {
        Self { service, kernel }
    }
}

#[async_trait::async_trait]
impl t3rnel_runtime::plugin_grpc::CommsEmitPort for PluginCommsEmit {
    async fn emit_notice(
        &self,
        plugin_id: &str,
        level: &str,
        title: &str,
        body: &str,
        link: &str,
        kind: Option<&str>,
        thread_key: Option<&str>,
    ) {
        let severity = match level {
            "warning" => Severity::Warn,
            // action-required is the plugin asking the operator to do
            // something — escalate so it also lands in #sys-alerts.
            "action-required" | "action_required" => Severity::Error,
            _ => Severity::Info,
        };
        // Kind override is route-matched like any envelope kind; only a
        // conservative charset is accepted so a plugin can't smuggle
        // glob-matching tricks into routing.
        let kind = kind
            .map(|k| {
                k.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '*'))
                    .take(80)
                    .collect::<String>()
            })
            .filter(|k| !k.is_empty());
        let mut env = Envelope::new(
            Source::Plugin(plugin_id.to_string()),
            kind.unwrap_or_else(|| "plugin.notify".to_string()),
        );
        env.severity = severity;
        env.title = title.chars().take(120).collect();
        env.body = body.chars().take(3500).collect();
        // moltbook.* events carry already-public post content (the plugin
        // published them publicly), so they may reach the public #moltbook
        // channel; everything else stays plugin-private.
        env.data_class = if env.kind.starts_with("moltbook.") {
            DataClass::Public
        } else {
            DataClass::PluginPrivate
        };
        if let Some(tk) = thread_key {
            let tk: String = tk.chars().take(200).collect();
            if !tk.trim().is_empty() {
                env.thread_key = Some(tk);
            }
        }
        if !link.trim().is_empty() {
            env.links.push(Link {
                label: "open".to_string(),
                url: link.trim().chars().take(500).collect(),
            });
        }
        self.service.emit(env).await;
    }

    async fn request_publish(
        &self,
        plugin_id: &str,
        target: &str,
        body_sha256: &str,
        summary: &str,
    ) -> Result<String, String> {
        use crate::pending_actions::{self, CreatePendingRequest, PendingKind};
        // The approval binds to the exact payload hash via detail_ref —
        // action_hash covers kind+summary+detail_ref+callback+agent, so an
        // approval for one body can never authorise different bytes (§9).
        let item = pending_actions::create_pending(CreatePendingRequest {
            // The whole post, so the approver reads exactly what will be published.
            summary: format!(
                "Publish to {target}: {}",
                summary.chars().take(PUBLISH_SUMMARY_MAX_CHARS).collect::<String>()
            ),
            kind: Some(PendingKind::Approval),
            detail_ref: Some(body_sha256.to_string()),
            agent: Some(plugin_id.to_string()),
            callback: Some("comms.publish.post".to_string()),
            risk: Some("high".to_string()),
            ttl_secs: None,
            wa_message_id: None,
            requested_by: Some(plugin_id.to_string()),
            bound_principal: None,
            policy_snapshot_hash: Some(pending_actions::policy_snapshot_hash(
                &serde_json::json!(self.kernel.config.conversations.operators),
                &self.kernel.config.conversations.guest_policy,
            )),
        });
        Ok(item.id)
    }

    async fn publish_permit(
        &self,
        plugin_id: &str,
        approval_id: &str,
        body_sha256: &str,
    ) -> bool {
        use crate::pending_actions::{self, PendingState};
        let Some(item) = pending_actions::get_pending(approval_id) else {
            return false;
        };
        publish_permit_matches(
            item.state == PendingState::Approved,
            item.agent.as_deref(),
            plugin_id,
            item.callback.as_deref(),
            item.detail_ref.as_deref(),
            item.expires_at,
            body_sha256,
        )
    }
}

/// `comms.publish.post` permit predicate (§9): an approval authorises only
/// the plugin that raised it, only while it is Approved, still carries the
/// `comms.publish.post` callback, its `detail_ref` binds the exact same
/// body hash, and it has not expired. Extracted for unit testing — every
/// clause is a distinct bypass vector.
fn publish_permit_matches(
    approved: bool,
    owner: Option<&str>,
    caller: &str,
    callback: Option<&str>,
    detail_ref: Option<&str>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    body_sha256: &str,
) -> bool {
    approved
        && owner == Some(caller)
        && callback == Some("comms.publish.post")
        && detail_ref == Some(body_sha256)
        && expires_at.map(|e| e > chrono::Utc::now()).unwrap_or(true)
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
    #[test]
    fn a_disconnected_slack_adapter_is_an_outage_not_a_missing_channel() {
        use super::is_permanent_slack_error as perm;
        // Real failure: slack.com unreachable, so the digest was dropped for good.
        assert!(!perm("Channel 'slack' not found. Available channels: []"));
        assert!(perm("slack channel '#nope' not found"));
        assert!(perm("channel_not_found"));
        assert!(perm("invalid_auth"));
        assert!(!perm("slack directory list: conversations.list: transport: timed out"));
    }

    #[test]
    fn operator_recipients_covers_every_handset_once() {
        use super::operator_recipients;
        assert_eq!(
            operator_recipients(Some("263700000001"), Some("263700000002")),
            vec!["263700000001", "263700000002"]
        );
        // The same number written two ways is one recipient.
        assert_eq!(
            operator_recipients(Some("+263700000001"), Some("263700000001; 263700000002")),
            vec!["+263700000001", "263700000002"]
        );
        assert_eq!(operator_recipients(None, Some(" , ")), Vec::<String>::new());
        assert!(operator_recipients(None, None).is_empty());
    }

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

    #[test]
    fn publish_permit_binds_owner_callback_hash_and_expiry() {
        use chrono::{Duration, Utc};
        let hash = "a".repeat(64);
        let future = Some(Utc::now() + Duration::hours(1));
        let past = Some(Utc::now() - Duration::hours(1));
        // Happy path.
        assert!(publish_permit_matches(
            true,
            Some("org.t3rnel.social"),
            "org.t3rnel.social",
            Some("comms.publish.post"),
            Some(&hash),
            future,
            &hash,
        ));
        // Not approved.
        assert!(!publish_permit_matches(
            false, Some("p"), "p", Some("comms.publish.post"), Some(&hash), future, &hash,
        ));
        // Different plugin spending the approval.
        assert!(!publish_permit_matches(
            true, Some("org.a"), "org.b", Some("comms.publish.post"), Some(&hash), future, &hash,
        ));
        // Unowned approval (legacy/None agent) fails closed.
        assert!(!publish_permit_matches(
            true, None, "p", Some("comms.publish.post"), Some(&hash), future, &hash,
        ));
        // Wrong callback — an approval for something else.
        assert!(!publish_permit_matches(
            true, Some("p"), "p", Some("other.callback"), Some(&hash), future, &hash,
        ));
        // Hash mismatch — approval for different bytes.
        assert!(!publish_permit_matches(
            true,
            Some("p"),
            "p",
            Some("comms.publish.post"),
            Some(&"b".repeat(64)),
            future,
            &hash,
        ));
        // Expired.
        assert!(!publish_permit_matches(
            true, Some("p"), "p", Some("comms.publish.post"), Some(&hash), past, &hash,
        ));
        // No expiry set is allowed (operator chose no TTL).
        assert!(publish_permit_matches(
            true, Some("p"), "p", Some("comms.publish.post"), Some(&hash), None, &hash,
        ));
    }
}

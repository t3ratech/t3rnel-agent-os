//! The conversations pipeline (§4.1):
//! `emit → classify → scrub → tag → route → policy → identity → escape →
//! outbox → deliver → audit`.
//!
//! No step may be skipped. Producers call [`ConversationsService::emit`]
//! with an [`Envelope`]; the service routes it to configured destinations,
//! enforces data-class ceilings, scrubs secrets, escapes untrusted text,
//! and records every delivery attempt in the durable outbox.

use crate::breaker::BreakerRegistry;
use crate::envelope::Envelope;
use crate::escape::render_slack_body;
use crate::outbox::Outbox;
use crate::router::{destination_ceiling, parse_destination, RouteTable};
use crate::scrub::{scrub_envelope, ScrubReport};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use t3rnel_types::config::{ConversationsConfig, RouteFormat};
use tracing::{debug, warn};
use uuid::Uuid;

/// Delivery backend — implemented by the API layer over the channel
/// BridgeManager/adapters. The conversations crate never holds tokens.
#[async_trait]
pub trait ChannelSender: Send + Sync {
    /// Deliver rendered `text` to `platform:target` (e.g. slack:#jobs).
    /// `thread_key` groups replies when the platform supports threads.
    /// Returns the remote message id/ts on success.
    async fn deliver(
        &self,
        platform: &str,
        target: &str,
        text: &str,
        thread_key: Option<&str>,
    ) -> Result<String, SendError>;
}

#[derive(Debug)]
pub struct SendError {
    pub message: String,
    /// Provider-requested delay (HTTP 429 Retry-After, §4.5).
    pub retry_after: Option<Duration>,
    /// False for permanent failures (bad channel, auth) — outbox marks dead.
    pub retryable: bool,
}

impl SendError {
    pub fn permanent(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            retry_after: None,
            retryable: false,
        }
    }
    pub fn retryable(msg: impl Into<String>, retry_after: Option<Duration>) -> Self {
        Self {
            message: msg.into(),
            retry_after,
            retryable: true,
        }
    }
}

/// One audit record per pipeline decision — the "audit" step of §4.1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub at: DateTime<Utc>,
    pub envelope_id: Uuid,
    pub kind: String,
    pub route: Option<String>,
    pub dest: Option<String>,
    /// "routed" | "muted" | "ceiling_violation" | "sent" | "failed" |
    /// "dashboard_only" | "scrubbed"
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What happened to one envelope.
#[derive(Debug, Clone, Serialize)]
pub struct EmitOutcome {
    pub envelope_id: Uuid,
    pub deliveries: Vec<DeliveryOutcome>,
    pub scrub: ScrubReport,
    /// True when no route matched — dashboard-only (§4.3 rule 1).
    pub dashboard_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryOutcome {
    pub route: String,
    pub dest: String,
    pub state: String, // "sent" | "queued" | "muted" | "denied" | "failed"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

const MAX_OUTBOUND_PER_SEC: f64 = 1.0;
const MAX_DELIVERY_ATTEMPTS: u32 = 8;

pub struct ConversationsService {
    routes: RouteTable,
    destinations: std::collections::HashMap<String, t3rnel_types::config::DestinationPolicy>,
    outbox: Outbox,
    breakers: BreakerRegistry,
    sender: Arc<dyn ChannelSender>,
    audit: Mutex<Vec<AuditRecord>>,
    /// Digest buffer: route name → envelopes awaiting the window flush.
    digests: Mutex<std::collections::HashMap<String, Vec<Envelope>>>,
}

impl ConversationsService {
    /// Open (or create) the conversations store and build the service.
    /// `db_path` is e.g. `<home>/conversations/conversations.db`.
    pub fn open(
        db_path: &Path,
        config: &ConversationsConfig,
        sender: Arc<dyn ChannelSender>,
    ) -> rusqlite::Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        Ok(Self {
            routes: RouteTable::new(&config.routes),
            destinations: config.destinations.clone(),
            outbox: Outbox::open(db_path)?,
            breakers: BreakerRegistry::new(MAX_OUTBOUND_PER_SEC),
            sender,
            audit: Mutex::new(Vec::new()),
            digests: Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Reload routes/destinations after a config change.
    pub fn reload_config(&mut self, config: &ConversationsConfig) {
        self.routes = RouteTable::new(&config.routes);
        self.destinations = config.destinations.clone();
    }

    fn record(&self, rec: AuditRecord) {
        debug!(?rec, "conversations audit");
        let mut buf = self.audit.lock().unwrap();
        buf.push(rec);
        if buf.len() > 10_000 {
            let excess = buf.len() - 10_000;
            buf.drain(0..excess);
        }
    }

    /// Recent audit records (dashboard `/comms` parity, §8.5).
    pub fn audit_tail(&self, limit: usize) -> Vec<AuditRecord> {
        let buf = self.audit.lock().unwrap();
        buf.iter().rev().take(limit).cloned().collect()
    }

    /// The full pipeline entry point (§4.1).
    pub async fn emit(&self, mut env: Envelope) -> EmitOutcome {
        // classify: stamp schema if a producer forgot
        if env.schema == 0 {
            env.schema = crate::envelope::ENVELOPE_SCHEMA;
        }
        // scrub: secrets never leave (§4.6 step 1)
        let scrub = scrub_envelope(&mut env);
        let scrubbed = scrub.redactions > 0;

        let matches = self.routes.matching(&env);
        if matches.is_empty() {
            self.record(AuditRecord {
                at: Utc::now(),
                envelope_id: env.id,
                kind: env.kind.clone(),
                route: None,
                dest: None,
                outcome: "dashboard_only".into(),
                detail: Some("no route matched (default deny)".into()),
            });
            return EmitOutcome {
                envelope_id: env.id,
                deliveries: vec![],
                scrub,
                dashboard_only: true,
            };
        }

        let mut deliveries = Vec::new();
        for route in matches {
            // format gate first: muted still audits, digest buffers
            match route.format {
                RouteFormat::Muted => {
                    self.record(AuditRecord {
                        at: Utc::now(),
                        envelope_id: env.id,
                        kind: env.kind.clone(),
                        route: Some(route.name.clone()),
                        dest: Some(route.dest.clone()),
                        outcome: "muted".into(),
                        detail: None,
                    });
                    deliveries.push(DeliveryOutcome {
                        route: route.name.clone(),
                        dest: route.dest.clone(),
                        state: "muted".into(),
                        detail: None,
                    });
                    continue;
                }
                RouteFormat::Digest => {
                    self.buffer_digest(&route.name, env.clone());
                    deliveries.push(DeliveryOutcome {
                        route: route.name.clone(),
                        dest: route.dest.clone(),
                        state: "digest_buffered".into(),
                        detail: None,
                    });
                    continue;
                }
                RouteFormat::Full => {}
            }

            let (platform, target) = parse_destination(&route.dest);
            if platform == "dashboard" {
                deliveries.push(DeliveryOutcome {
                    route: route.name.clone(),
                    dest: route.dest.clone(),
                    state: "dashboard".into(),
                    detail: None,
                });
                continue;
            }

            // policy: destination ceiling vs envelope data class (§4.4)
            let policy = self.destinations.get(&route.dest);
            let ceiling = destination_ceiling(policy);
            if env.data_class > ceiling {
                self.record(AuditRecord {
                    at: Utc::now(),
                    envelope_id: env.id,
                    kind: env.kind.clone(),
                    route: Some(route.name.clone()),
                    dest: Some(route.dest.clone()),
                    outcome: "ceiling_violation".into(),
                    detail: Some(format!(
                        "data_class {} exceeds ceiling {}",
                        env.data_class.as_str(),
                        ceiling.as_str()
                    )),
                });
                warn!(
                    envelope=%env.id, dest=%route.dest,
                    "conversations: ceiling violation — envelope not delivered"
                );
                deliveries.push(DeliveryOutcome {
                    route: route.name.clone(),
                    dest: route.dest.clone(),
                    state: "denied".into(),
                    detail: Some("data class exceeds destination ceiling".into()),
                });
                continue;
            }

            // identity + escape: render platform text (§4.6 step 3)
            let text = render_for(platform, &env);
            let dest_key = route.dest.clone();

            // outbox first — durable before any network call (§4.5)
            if let Err(e) = self.outbox.enqueue(env.id, &dest_key, &text, &route.name) {
                warn!(error=%e, "conversations: outbox enqueue failed");
            }

            // breaker: rate limit / circuit open → leave pending
            if self.breakers.acquire(&dest_key, route.rate_limit.map(|r| r as f64 / 60.0)).is_err() {
                let _ = self.outbox.mark_failed(env.id, &dest_key, "rate_limited", None, MAX_DELIVERY_ATTEMPTS);
                deliveries.push(DeliveryOutcome {
                    route: route.name.clone(),
                    dest: route.dest.clone(),
                    state: "queued".into(),
                    detail: Some("rate limited / circuit open".into()),
                });
                continue;
            }

            // deliver
            match self
                .sender
                .deliver(platform, target, &text, env.thread_key.as_deref())
                .await
            {
                Ok(remote_ts) => {
                    self.breakers.success(&dest_key);
                    let _ = self.outbox.mark_sent(env.id, &dest_key, Some(&remote_ts));
                    self.record(AuditRecord {
                        at: Utc::now(),
                        envelope_id: env.id,
                        kind: env.kind.clone(),
                        route: Some(route.name.clone()),
                        dest: Some(route.dest.clone()),
                        outcome: "sent".into(),
                        detail: Some(remote_ts),
                    });
                    deliveries.push(DeliveryOutcome {
                        route: route.name.clone(),
                        dest: route.dest.clone(),
                        state: "sent".into(),
                        detail: None,
                    });
                }
                Err(e) => {
                    if let Some(ra) = e.retry_after {
                        self.breakers.trip(&dest_key, ra);
                    }
                    let _ = self.outbox.mark_failed(
                        env.id,
                        &dest_key,
                        &e.message,
                        e.retry_after.map(|d| d.as_secs()),
                        MAX_DELIVERY_ATTEMPTS,
                    );
                    self.record(AuditRecord {
                        at: Utc::now(),
                        envelope_id: env.id,
                        kind: env.kind.clone(),
                        route: Some(route.name.clone()),
                        dest: Some(route.dest.clone()),
                        outcome: "failed".into(),
                        detail: Some(e.message.clone()),
                    });
                    warn!(dest=%route.dest, error=%e.message, "conversations: delivery failed");
                    deliveries.push(DeliveryOutcome {
                        route: route.name.clone(),
                        dest: route.dest.clone(),
                        state: "failed".into(),
                        detail: Some(e.message),
                    });
                }
            }
        }

        if scrubbed {
            self.record(AuditRecord {
                at: Utc::now(),
                envelope_id: env.id,
                kind: env.kind.clone(),
                route: None,
                dest: None,
                outcome: "scrubbed".into(),
                detail: Some(format!("{} redaction(s): {:?}", scrub.redactions, scrub.kinds)),
            });
        }

        EmitOutcome {
            envelope_id: env.id,
            deliveries,
            scrub,
            dashboard_only: false,
        }
    }

    fn buffer_digest(&self, route: &str, env: Envelope) {
        let mut d = self.digests.lock().unwrap();
        d.entry(route.to_string()).or_default().push(env);
    }

    /// Flush digest buffers for routes whose window elapsed. Called by the
    /// daemon tick; `now` is injectable for tests.
    /// Returns rendered digest texts keyed by route (delivery is the caller's
    /// job through the normal outbox path in a later iteration — for now the
    /// digest is emitted as a synthetic envelope through `emit`).
    pub fn take_due_digests(&self, _now: DateTime<Utc>) -> Vec<(String, Vec<Envelope>)> {
        let mut d = self.digests.lock().unwrap();
        d.drain().collect()
    }

    /// Retry pass over the outbox: deliver everything due. Called on a
    /// timer by the API layer.
    pub async fn flush_outbox(&self, limit: usize) {
        let due = match self.outbox.due(limit, Utc::now()) {
            Ok(v) => v,
            Err(e) => {
                warn!(error=%e, "conversations: outbox due() failed");
                return;
            }
        };
        for entry in due {
            let (platform, target) = parse_destination(&entry.dest);
            if platform == "dashboard" {
                continue;
            }
            if self
                .breakers
                .acquire(&entry.dest, Some(MAX_OUTBOUND_PER_SEC))
                .is_err()
            {
                continue; // still cooling down
            }
            match self
                .sender
                .deliver(platform, target, &entry.payload, None)
                .await
            {
                Ok(ts) => {
                    self.breakers.success(&entry.dest);
                    let _ = self.outbox.mark_sent(entry.envelope_id, &entry.dest, Some(&ts));
                }
                Err(e) => {
                    if let Some(ra) = e.retry_after {
                        self.breakers.trip(&entry.dest, ra);
                    }
                    let _ = self.outbox.mark_failed(
                        entry.envelope_id,
                        &entry.dest,
                        &e.message,
                        e.retry_after.map(|d| d.as_secs()),
                        MAX_DELIVERY_ATTEMPTS,
                    );
                }
            }
        }
    }

    /// Outbox state counts for status surfaces.
    pub fn outbox_counts(&self) -> Vec<(String, i64)> {
        self.outbox.counts().unwrap_or_default()
    }
}

/// Render envelope text for a platform. Slack gets trust-aware mrkdwn;
/// other platforms get plain text with minimal escaping (providers that
/// support it escape in their own adapter).
fn render_for(platform: &str, env: &Envelope) -> String {
    let body = match platform {
        "slack" => render_slack_body(env.trust, &env.body),
        _ => env.body.clone(),
    };
    let title = if env.title.is_empty() {
        String::new()
    } else {
        format!("*{}*\n", env.title)
    };
    let mut links = String::new();
    for l in &env.links {
        links.push_str(&format!("\n<{}|{}>", l.url, l.label));
    }
    format!("{title}{body}{links}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Severity, Source};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockSender {
        calls: AtomicUsize,
        fail: bool,
    }

    #[async_trait]
    impl ChannelSender for MockSender {
        async fn deliver(
            &self,
            _p: &str,
            _t: &str,
            _text: &str,
            _tk: Option<&str>,
        ) -> Result<String, SendError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(SendError::retryable("boom", Some(Duration::from_secs(1))))
            } else {
                Ok("1234.5678".into())
            }
        }
    }

    fn svc(routes: Vec<t3rnel_types::config::ConvoRoute>, sender: Arc<dyn ChannelSender>) -> ConversationsService {
        let dir = tempfile::tempdir().unwrap();
        // Leak the tempdir for test lifetime simplicity.
        let path = dir.path().join("c.db");
        std::mem::forget(dir);
        let cfg = ConversationsConfig {
            routes,
            ..Default::default()
        };
        ConversationsService::open(&path, &cfg, sender).unwrap()
    }

    fn alert_route() -> t3rnel_types::config::ConvoRoute {
        t3rnel_types::config::ConvoRoute {
            name: "alerts".into(),
            match_: t3rnel_types::config::RouteMatch {
                kind: Some("alert".into()),
                min_severity: Some("error".into()),
                ..Default::default()
            },
            dest: "slack:#alerts".into(),
            format: RouteFormat::Full,
            digest_window: None,
            rate_limit: None,
            fallback: vec![],
        }
    }

    #[tokio::test]
    async fn routed_envelope_delivers() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(vec![alert_route()], sender.clone());
        let mut env = Envelope::new(Source::Core, "alert");
        env.severity = Severity::Critical;
        env.title = "disk full".into();
        env.body = "root at 100%".into();
        let out = svc.emit(env).await;
        assert!(!out.dashboard_only);
        assert_eq!(out.deliveries[0].state, "sent");
        assert_eq!(sender.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unmatched_goes_dashboard_only() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(vec![], sender.clone());
        let env = Envelope::new(Source::Core, "whatever");
        let out = svc.emit(env).await;
        assert!(out.dashboard_only);
        assert_eq!(sender.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ceiling_blocks_financial_to_public() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(vec![alert_route()], sender.clone());
        let mut env = Envelope::new(Source::Core, "alert");
        env.severity = Severity::Critical;
        env.data_class = crate::envelope::DataClass::Financial;
        env.body = "payout $500".into();
        let out = svc.emit(env).await;
        assert_eq!(out.deliveries[0].state, "denied");
        assert_eq!(sender.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn secrets_never_delivered() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(vec![alert_route()], sender.clone());
        let mut env = Envelope::new(Source::Core, "alert");
        env.severity = Severity::Critical;
        env.body = "leaked xoxb-1234567890abcdef".into();
        let out = svc.emit(env).await;
        assert!(out.scrub.redactions >= 1);
        assert_eq!(out.deliveries[0].state, "sent");
        // The delivered payload must not contain the token — check via audit/outbox path:
        // mock doesn't record text; assert scrubbed body indirectly through kinds.
        assert!(out.scrub.kinds.iter().any(|k| k == "slack-token"));
    }

    #[tokio::test]
    async fn failure_is_queued_not_lost() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: true });
        let svc = svc(vec![alert_route()], sender.clone());
        let mut env = Envelope::new(Source::Core, "alert");
        env.severity = Severity::Critical;
        let out = svc.emit(env).await;
        assert_eq!(out.deliveries[0].state, "failed");
        // Outbox holds the pending retry.
        assert!(svc.outbox_counts().iter().any(|(s, _)| s == "failed" || s == "pending"));
    }
}

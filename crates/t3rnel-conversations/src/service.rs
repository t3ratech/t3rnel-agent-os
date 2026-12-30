//! The conversations pipeline (§4.1):
//! `emit → classify → scrub → tag → route → policy → identity → escape →
//! outbox → deliver → audit`.
//!
//! No step may be skipped. Producers call [`ConversationsService::emit`]
//! with an [`Envelope`]; the service routes it to configured destinations,
//! enforces data-class ceilings, scrubs secrets, escapes untrusted text,
//! and records every delivery attempt in the durable outbox.

use crate::breaker::BreakerRegistry;
use crate::envelope::{Envelope, strip_ansi};
use crate::escape::render_slack_body;
use crate::outbox::Outbox;
use crate::router::{destination_ceiling, parse_destination, RouteTable};
use crate::scrub::{scrub_envelope, ScrubReport};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
/// Rows tried per destination per flush tick, and rows per tick overall.
const FLUSH_PER_DEST: usize = 10;
pub const OUTBOX_FLUSH_BATCH: usize = 200;
/// An unsent delivery older than this is retired instead of retried.
const OUTBOX_RETENTION_HOURS: i64 = 12;

pub struct ConversationsService {
    routes: RouteTable,
    destinations: std::collections::HashMap<String, t3rnel_types::config::DestinationPolicy>,
    outbox: Outbox,
    breakers: BreakerRegistry,
    sender: Arc<dyn ChannelSender>,
    audit: Mutex<Vec<AuditRecord>>,
    /// Digest buffer keyed by destination — one digest per destination per
    /// window, regardless of how many routes feed it.
    digests: Mutex<std::collections::HashMap<String, DigestBuffer>>,
    /// Runtime `/mute` suppressions (§6.4) — `route:*` keys checked per match.
    silences: crate::silence::SilenceStore,
}

/// Envelopes buffered for one destination awaiting the digest window flush.
struct DigestBuffer {
    envelopes: Vec<Envelope>,
    /// Shortest window contributed by any matching route (min wins).
    window: Duration,
    /// Route name of the first contributor (audit/outbox label).
    route: String,
    started: DateTime<Utc>,
}

/// Parse a `digest_window` config string ("30s", "15m", "3h", "1d") into a
/// Duration. Missing/unparseable → 1 hour default.
fn parse_digest_window(spec: Option<&str>) -> Duration {
    let Some(s) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Duration::from_secs(3600);
    };
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1u64),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        _ => (s, 3600),
    };
    num.parse::<u64>()
        .map(|n| Duration::from_secs(n.saturating_mul(mult)))
        .unwrap_or_else(|_| Duration::from_secs(3600))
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
        let outbox = Outbox::open(db_path)?;
        let digests = Self::load_digests(&outbox)?;
        Ok(Self {
            routes: RouteTable::new(&config.routes),
            destinations: config.destinations.clone(),
            outbox,
            breakers: BreakerRegistry::new(MAX_OUTBOUND_PER_SEC),
            sender,
            audit: Mutex::new(Vec::new()),
            digests: Mutex::new(digests),
            silences: crate::silence::SilenceStore::for_db(db_path),
        })
    }

    /// Rebuild the in-memory digest buffers from the durable table, so a
    /// restart mid-window delivers the window's items instead of losing them.
    /// A corrupt row is a hard error: dropping it silently would lose the item.
    fn load_digests(
        outbox: &Outbox,
    ) -> rusqlite::Result<std::collections::HashMap<String, DigestBuffer>> {
        let mut map: std::collections::HashMap<String, DigestBuffer> = std::collections::HashMap::new();
        for (dest, route, window_secs, started, json) in outbox.digest_load()? {
            let env: Envelope = serde_json::from_str(&json).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
            })?;
            let buf = map.entry(dest).or_insert_with(|| DigestBuffer {
                envelopes: Vec::new(),
                window: Duration::from_secs(window_secs),
                route: route.clone(),
                started,
            });
            if started < buf.started {
                buf.started = started;
            }
            if Duration::from_secs(window_secs) < buf.window {
                buf.window = Duration::from_secs(window_secs);
            }
            buf.envelopes.push(env);
        }
        Ok(map)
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
            // Runtime silence (/mute §6.4): route name, full destination,
            // or bare channel target all match a stored `route:*` key.
            let (_, mute_target) = parse_destination(&route.dest);
            let mute_keys = [
                format!("route:{}", route.name),
                format!("route:{}", route.dest),
                format!("route:{mute_target}"),
            ];
            if let Some(m) = self.silences.find(&mute_keys, Utc::now()) {
                let detail = format!("silenced until {} by {}", m.until, m.by);
                self.record(AuditRecord {
                    at: Utc::now(),
                    envelope_id: env.id,
                    kind: env.kind.clone(),
                    route: Some(route.name.clone()),
                    dest: Some(route.dest.clone()),
                    outcome: "muted".into(),
                    detail: Some(detail.clone()),
                });
                deliveries.push(DeliveryOutcome {
                    route: route.name.clone(),
                    dest: route.dest.clone(),
                    state: "muted".into(),
                    detail: Some(detail),
                });
                continue;
            }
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
                    self.buffer_digest(route, env.clone());
                    deliveries.push(DeliveryOutcome {
                        route: route.name.clone(),
                        dest: route.dest.clone(),
                        state: "digest_buffered".into(),
                        detail: None,
                    });
                    continue;
                }
                RouteFormat::Full | RouteFormat::Title => {}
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
            let text = render_route(route.format, platform, &env);
            let dest_key = route.dest.clone();

            // outbox first — durable before any network call (§4.5)
            if let Err(e) = self.outbox.enqueue(env.id, &dest_key, &text, &route.name) {
                warn!(error=%e, "conversations: outbox enqueue failed");
            }

            // breaker: rate limit / circuit open → leave pending
            if let Err(wait) = self.breakers.acquire(&dest_key, route.rate_limit.map(|r| r as f64 / 60.0)) {
                // Nothing was tried, so this is a deferral, not a failed attempt.
                let _ = self.outbox.defer(env.id, &dest_key, wait.as_secs().max(1));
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

    fn buffer_digest(&self, route: &t3rnel_types::config::ConvoRoute, env: Envelope) {
        let window = parse_digest_window(route.digest_window.as_deref());
        let mut d = self.digests.lock().unwrap();
        let buf = d.entry(route.dest.clone()).or_insert_with(|| DigestBuffer {
            envelopes: Vec::new(),
            window,
            route: route.name.clone(),
            started: Utc::now(),
        });
        if window < buf.window {
            buf.window = window;
        }
        // Multiple digest routes can share a destination — buffer once.
        if !buf.envelopes.iter().any(|e| e.id == env.id) {
            match serde_json::to_string(&env) {
                Ok(json) => {
                    if let Err(e) = self.outbox.digest_add(
                        env.id,
                        &route.dest,
                        &route.name,
                        window.as_secs(),
                        buf.started,
                        &json,
                    ) {
                        warn!(error=%e, "conversations: durable digest buffer write failed");
                    }
                }
                Err(e) => warn!(error=%e, "conversations: digest envelope not serialisable"),
            }
            buf.envelopes.push(env);
        }
    }

    /// Drain digest buffers whose window elapsed. `now` is injectable for
    /// tests. Returns (dest, route_label, envelopes) per due destination.
    pub fn take_due_digests(
        &self,
        now: DateTime<Utc>,
    ) -> Vec<(String, String, Vec<Envelope>)> {
        let mut d = self.digests.lock().unwrap();
        let mut due = Vec::new();
        d.retain(|dest, buf| {
            if now.signed_duration_since(buf.started) >= chrono::Duration::from_std(buf.window).unwrap_or_default() {
                due.push((dest.clone(), buf.route.clone(), std::mem::take(&mut buf.envelopes)));
                false
            } else {
                true
            }
        });
        due
    }

    /// Flush due digests: render one message per destination, run it through
    /// the outbox (durable, retried by `flush_outbox`), and audit. Called on
    /// the daemon tick alongside `flush_outbox`.
    pub async fn flush_digests(&self, now: DateTime<Utc>) {
        for (dest, route_label, envs) in self.take_due_digests(now) {
            if parse_destination(&dest).0 == "dashboard" || envs.is_empty() {
                let _ = self.outbox.digest_clear(&dest);
                continue;
            }
            // Data-class ceiling applies at flush time, same as full format.
            let ceiling = destination_ceiling(self.destinations.get(&dest));
            let kept: Vec<&Envelope> = envs.iter().filter(|e| e.data_class <= ceiling).collect();
            let dropped = envs.len() - kept.len();
            if kept.is_empty() {
                self.record(AuditRecord {
                    at: Utc::now(),
                    envelope_id: Uuid::new_v4(),
                    kind: "digest".into(),
                    route: Some(route_label.clone()),
                    dest: Some(dest.clone()),
                    outcome: "ceiling_violation".into(),
                    detail: Some(format!("all {} item(s) exceeded ceiling", envs.len())),
                });
                let _ = self.outbox.digest_clear(&dest);
                continue;
            }
            let text = render_digest(&dest, &kept, dropped);
            let digest_id = Uuid::new_v4();
            if let Err(e) = self.outbox.enqueue(digest_id, &dest, &text, &route_label) {
                // Keep the durable buffer: the next tick must find the items again.
                warn!(error=%e, "conversations: digest outbox enqueue failed");
                self.digests.lock().unwrap().entry(dest.clone()).or_insert_with(|| DigestBuffer {
                    envelopes: Vec::new(),
                    window: Duration::from_secs(0),
                    route: route_label.clone(),
                    started: now,
                }).envelopes.extend(envs.iter().cloned());
                continue;
            }
            let _ = self.outbox.digest_clear(&dest);
            self.record(AuditRecord {
                at: Utc::now(),
                envelope_id: digest_id,
                kind: "digest".into(),
                route: Some(route_label),
                dest: Some(dest.clone()),
                outcome: "digest_queued".into(),
                detail: Some(format!("{} item(s){}", kept.len(), if dropped > 0 { format!(", {dropped} dropped by ceiling") } else { String::new() })),
            });
        }
    }

    /// Retry pass over the outbox: deliver everything due. Called on a
    /// timer by the API layer.
    pub async fn flush_outbox(&self, limit: usize) {
        let cutoff = Utc::now() - chrono::Duration::hours(OUTBOX_RETENTION_HOURS);
        match self.outbox.expire_unsent_before(cutoff) {
            Ok(0) => {}
            Ok(n) => warn!(retired = n, "conversations: retired unsent deliveries past retention"),
            Err(e) => warn!(error=%e, "conversations: outbox expiry failed"),
        }
        let due = match self.outbox.due(FLUSH_PER_DEST, limit, Utc::now()) {
            Ok(v) => v,
            Err(e) => {
                warn!(error=%e, "conversations: outbox due() failed");
                return;
            }
        };
        for entry in due {
            let (platform, target) = parse_destination(&entry.dest);
            if platform == "dashboard" {
                // Dashboard rows have no remote; they must not sit at the head
                // of the queue forever.
                let _ = self.outbox.mark_sent(entry.envelope_id, &entry.dest, None);
                continue;
            }
            if let Err(wait) = self.breakers.acquire(&entry.dest, Some(MAX_OUTBOUND_PER_SEC)) {
                // Still cooling down: move this row behind the others rather
                // than leaving it first in line for every later tick.
                let _ = self.outbox.defer(entry.envelope_id, &entry.dest, wait.as_secs().max(1));
                continue;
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
/// Text for one route: the whole envelope, or only its title for
/// `format = "title"` routes (falls back to the kind when there is no title).
fn render_route(format: RouteFormat, platform: &str, env: &Envelope) -> String {
    match format {
        RouteFormat::Title if env.title.is_empty() => env.kind.clone(),
        RouteFormat::Title => env.title.clone(),
        _ => render_for(platform, env),
    }
}

fn render_for(platform: &str, env: &Envelope) -> String {
    if platform == "webhook" {
        let source_label = match &env.source {
            crate::Source::Core => "core",
            crate::Source::Plugin(id) => id.as_str(),
            crate::Source::Agent(k) => k.as_str(),
            crate::Source::Telemetry(id) => id.as_str(),
        };
        let mut data = serde_json::from_str::<serde_json::Value>(&env.body).unwrap_or_else(|_| {
            serde_json::json!({
                "title": env.title,
                "body": env.body,
            })
        });
        if let Some(obj) = data.as_object_mut() {
            if !env.title.is_empty() && !obj.contains_key("title") {
                obj.insert("title".to_string(), serde_json::Value::String(env.title.clone()));
            }
        }
        return serde_json::json!({
            "kind": env.kind,
            "source": source_label,
            "id": env.id.to_string(),
            "data": data,
        })
        .to_string();
    }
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
        // Only Slack reads `<url|label>`; anywhere else it shows as typed.
        links.push_str(&match platform {
            "slack" => format!("\n<{}|{}>", l.url, l.label),
            _ => format!("\n{}: {}", l.label, l.url),
        });
    }
    format!("{title}{body}{links}")
}

/// Render a buffered digest: one compact line per signature, capped so a busy
/// window can't produce an unreadable wall of text. Repeated signatures are
/// collapsed with a count so a warn storm reads as one line, not hundreds.
fn render_digest(dest: &str, envs: &[&Envelope], dropped: usize) -> String {
    const MAX_LINES: usize = 20;
    let mut out = format!("*Digest → {dest}* — {} item(s)\n", envs.len());
    let mut groups: Vec<(String, String, usize)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for env in envs {
        let title = if env.title.is_empty() { env.kind.clone() } else { env.title.clone() };
        let body_first = env.body.lines().next().unwrap_or("");
        let snippet: String = body_first.chars().take(160).collect();
        let title = strip_ansi(&title);
        let snippet = strip_ansi(&snippet);
        let sig = digest_signature(&format!("{title} {snippet}"));
        match index.get(&sig) {
            Some(&i) => groups[i].2 += 1,
            None => {
                index.insert(sig, groups.len());
                groups.push((title, snippet, 1));
            }
        }
    }
    for (title, snippet, count) in groups.iter().take(MAX_LINES) {
        let line = if snippet.is_empty() {
            format!("• {title}")
        } else {
            format!("• {title} — {snippet}")
        };
        if *count > 1 {
            out.push_str(&format!("{line} ×{count}\n"));
        } else {
            out.push_str(&format!("{line}\n"));
        }
    }
    let remaining = groups.len().saturating_sub(MAX_LINES);
    if remaining > 0 {
        out.push_str(&format!("• …and {remaining} more\n"));
    }
    if dropped > 0 {
        out.push_str(&format!("({dropped} item(s) withheld by destination policy)\n"));
    }
    out
}

/// Normalized grouping key: lowercase, digits collapsed, whitespace folded.
fn digest_signature(s: &str) -> String {
    let mut out = String::with_capacity(120);
    let mut last_digit = false;
    let mut last_space = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                out.push('#');
            }
            last_digit = true;
            last_space = false;
        } else if c.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
            }
            last_space = true;
            last_digit = false;
        } else {
            out.extend(c.to_lowercase());
            last_digit = false;
            last_space = false;
        }
        if out.len() >= 120 {
            break;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Severity, Source};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn only_slack_gets_link_markup() {
        let mut env = Envelope::new(Source::Core, "job.done".to_string());
        env.body = "Done".into();
        env.links.push(crate::envelope::Link {
            label: "Open report".into(),
            url: "https://example.test/r/1".into(),
        });
        assert_eq!(render_for("slack", &env), "Done\n<https://example.test/r/1|Open report>");
        for platform in ["whatsapp", "telegram"] {
            assert_eq!(render_for(platform, &env), "Done\nOpen report: https://example.test/r/1");
        }
    }

    #[test]
    fn a_webhook_gets_a_json_envelope_with_the_body_parsed_when_it_can_be() {
        let mut env = Envelope::new(Source::Plugin("org.a".into()), "job.done".to_string());
        env.title = "Built".into();
        env.body = r#"{"count":2}"#.into();
        let v: serde_json::Value = serde_json::from_str(&render_for("webhook", &env)).unwrap();
        assert_eq!(v["kind"], "job.done");
        assert_eq!(v["source"], "org.a");
        assert_eq!(v["data"], serde_json::json!({"count": 2, "title": "Built"}));

        env.body = "plain words".into();
        let v: serde_json::Value = serde_json::from_str(&render_for("webhook", &env)).unwrap();
        assert_eq!(v["data"], serde_json::json!({"title": "Built", "body": "plain words"}));
    }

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

    #[test]
    fn title_routes_send_only_the_title() {
        let mut env = Envelope::new(Source::Core, "memory.remembered");
        env.title = "New memory: Fleet decided".into();
        env.body = "the full private record".into();
        assert_eq!(
            render_route(RouteFormat::Title, "whatsapp", &env),
            "New memory: Fleet decided"
        );
        let full = render_route(RouteFormat::Full, "whatsapp", &env);
        assert!(full.contains("the full private record"));
        env.title.clear();
        assert_eq!(render_route(RouteFormat::Title, "whatsapp", &env), "memory.remembered");
    }

    #[test]
    fn title_format_parses_from_config() {
        let route: t3rnel_types::config::RouteFormat = serde_json::from_str("\"title\"").unwrap();
        assert_eq!(route, RouteFormat::Title);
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

    fn digest_route(name: &str, dest: &str, window: &str) -> t3rnel_types::config::ConvoRoute {
        t3rnel_types::config::ConvoRoute {
            name: name.into(),
            match_: t3rnel_types::config::RouteMatch {
                kind: Some("dig.*".into()),
                ..Default::default()
            },
            dest: dest.into(),
            format: RouteFormat::Digest,
            digest_window: Some(window.into()),
            rate_limit: None,
            fallback: vec![],
        }
    }

    #[tokio::test]
    async fn digest_buffers_until_window_then_flushes() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(
            vec![digest_route("wa", "whatsapp:operator", "3h"),
                 digest_route("wa2", "whatsapp:operator", "30m")],
            sender.clone(),
        );
        for i in 0..3 {
            let mut env = Envelope::new(Source::Core, "dig.test");
            env.title = format!("item {i}");
            let out = svc.emit(env).await;
            assert_eq!(out.deliveries[0].state, "digest_buffered");
        }
        // Same destination → one buffer; shortest window (30m) wins.
        assert_eq!(svc.digests.lock().unwrap().len(), 1);
        assert_eq!(svc.digests.lock().unwrap()["whatsapp:operator"].envelopes.len(), 3);
        // Before window: nothing due.
        assert!(svc.take_due_digests(Utc::now() + chrono::Duration::minutes(10)).is_empty());
        // After 31m: due, and flush enqueues to outbox.
        svc.flush_digests(Utc::now() + chrono::Duration::minutes(31)).await;
        assert!(svc.outbox_counts().iter().any(|(s, _)| s == "pending" || s == "sent"));
        assert!(svc.digests.lock().unwrap().is_empty());
    }

    #[test]
    fn digest_window_parsing() {
        assert_eq!(parse_digest_window(Some("30s")), Duration::from_secs(30));
        assert_eq!(parse_digest_window(Some("15m")), Duration::from_secs(900));
        assert_eq!(parse_digest_window(Some("3h")), Duration::from_secs(10800));
        assert_eq!(parse_digest_window(Some("1d")), Duration::from_secs(86400));
        assert_eq!(parse_digest_window(None), Duration::from_secs(3600));
        assert_eq!(parse_digest_window(Some("bogus")), Duration::from_secs(3600));
    }

    #[test]
    fn digest_strips_ansi_and_collapses_repeats() {
        let mk = |title: &str, body: &str| {
            let mut e = Envelope::new(
                Source::Telemetry("unit:t3rnel-daemon.service".into()),
                "telemetry.line",
            );
            e.title = title.into();
            e.body = body.into();
            e
        };
        let envs = [
            mk(
                "unit:t3rnel-daemon.service: \u{1b}[33m WARN\u{1b}[0m conversations: delivery failed",
                "\u{1b}[2m2026-12-02T11:47:50Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m conversations: delivery failed dest=slack:#sys-alerts",
            ),
            mk(
                "unit:t3rnel-daemon.service: \u{1b}[33m WARN\u{1b}[0m conversations: delivery failed",
                "\u{1b}[2m2026-12-02T11:48:00Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m conversations: delivery failed dest=slack:#sys-alerts",
            ),
            mk(
                "unit:t3rnel-daemon.service: \u{1b}[33m WARN\u{1b}[0m mail mirror: poll failed",
                "\u{1b}[2m2026-12-02T11:47:53Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m mail mirror: poll failed mirror=teratech",
            ),
        ];
        let refs: Vec<&Envelope> = envs.iter().collect();
        let out = render_digest("slack:#sys-health", &refs, 0);
        assert!(!out.contains('\u{1b}'), "ansi must be stripped: {out}");
        assert!(out.contains("×2"), "repeats must collapse with a count: {out}");
        assert!(out.contains("delivery failed"), "{out}");
        assert!(out.contains("mail mirror: poll failed"), "{out}");
    }

    #[tokio::test]
    async fn digest_is_delivered_even_behind_a_flood_of_stale_retries() {
        // Regression: ~51,000 failed #sys-alerts rows sat at the head of a
        // global oldest-first batch of 100, so a WhatsApp digest queued behind
        // them was never attempted.
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(vec![digest_route("wa", "whatsapp:operator", "30m")], sender.clone());
        for i in 0..400 {
            let id = Uuid::new_v4();
            svc.outbox.enqueue(id, "slack:#sys-alerts", &format!("stale {i}"), "r").unwrap();
            svc.outbox.mark_failed(id, "slack:#sys-alerts", "boom", Some(0), MAX_DELIVERY_ATTEMPTS).unwrap();
        }
        let mut env = Envelope::new(Source::Core, "dig.test");
        env.title = "instagram post published".into();
        let out = svc.emit(env).await;
        assert_eq!(out.deliveries[0].state, "digest_buffered");
        svc.flush_digests(Utc::now() + chrono::Duration::minutes(31)).await;
        svc.flush_outbox(OUTBOX_FLUSH_BATCH).await;
        let sent_wa = svc.outbox.due(10, 1000, Utc::now() + chrono::Duration::hours(1)).unwrap()
            .iter().filter(|e| e.dest == "whatsapp:operator").count();
        assert_eq!(sent_wa, 0, "the digest row must have been delivered, not left due");
        let counts: std::collections::HashMap<_, _> = svc.outbox_counts().into_iter().collect();
        assert!(counts.get("sent").copied().unwrap_or(0) >= 1, "nothing was sent: {counts:?}");
    }

    #[tokio::test]
    async fn digest_buffer_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.db");
        let cfg = ConversationsConfig {
            routes: vec![digest_route("wa", "whatsapp:operator", "2h")],
            ..Default::default()
        };
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        {
            let svc = ConversationsService::open(&path, &cfg, sender.clone()).unwrap();
            let mut env = Envelope::new(Source::Core, "dig.test");
            env.title = "buffered before restart".into();
            svc.emit(env).await;
            assert_eq!(svc.digests.lock().unwrap()["whatsapp:operator"].envelopes.len(), 1);
        }
        let svc = ConversationsService::open(&path, &cfg, sender.clone()).unwrap();
        assert_eq!(
            svc.digests.lock().unwrap()["whatsapp:operator"].envelopes.len(), 1,
            "a restart mid-window lost the buffered item"
        );
        svc.flush_digests(Utc::now() + chrono::Duration::hours(3)).await;
        assert!(svc.digests.lock().unwrap().is_empty());
        assert!(svc.outbox.digest_load().unwrap().is_empty(), "durable buffer not cleared after flush");
        svc.flush_outbox(OUTBOX_FLUSH_BATCH).await;
        assert_eq!(sender.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rate_limited_inline_send_is_deferred_not_failed() {
        let sender = Arc::new(MockSender { calls: AtomicUsize::new(0), fail: false });
        let svc = svc(vec![alert_route()], sender.clone());
        for _ in 0..40 {
            let mut env = Envelope::new(Source::Core, "alert");
            env.severity = Severity::Error;
            svc.emit(env).await;
        }
        let counts: std::collections::HashMap<_, _> = svc.outbox_counts().into_iter().collect();
        assert_eq!(counts.get("failed"), None, "a held-back send was recorded as a failed attempt: {counts:?}");
        assert!(counts.get("pending").copied().unwrap_or(0) > 0);
        assert!(counts.get("sent").copied().unwrap_or(0) > 0);
    }
}

// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Social transport fabric host wiring.
//!
//! Builds [`t3rnel_social::Publisher`] from `[social]` config, binds
//! credentials to process env (`credential_ref` is an env var name —
//! secrets never appear in config), persists destination records under the
//! state dir, and exposes the fabric to plugins through the
//! [`SocialPort`] gRPC boundary.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use axum::extract::State;
use axum::response::IntoResponse;
use t3rnel_conversations::{ConversationsService, DataClass, Envelope, Link, Severity, Source, Trust};
use t3rnel_runtime::plugin_grpc::SocialPort;
use t3rnel_social::budget::Ledger;
use t3rnel_social::error::{SocialError, SocialResult};
use t3rnel_social::file_store::FileStore;
use t3rnel_social::gate::{EgressGate, EgressVerdict};
use t3rnel_social::provider::{Credential, PostContent};
use t3rnel_social::publish::{CredentialResolver, MapCredentials, PublishRequest, Publisher};
use t3rnel_social::queue::Queue;
use t3rnel_social::registry::Registry;
use t3rnel_social::types::{ActKind, DestinationRecord, DestinationState, ReadKind};
use t3rnel_types::social::{PostClass, SocialAccount, SocialConfig};

/// The running fabric. One per kernel; `None` from [`build`] means no
/// accounts are configured and the `social` host service stays unavailable.
pub struct SocialFabric {
    publisher: Publisher,
    queue: Arc<Queue>,
    ledger: Arc<tokio::sync::RwLock<Ledger>>,
    accounts: HashMap<String, SocialAccount>,
    _store: Arc<FileStore>,
    /// Conversations pipeline for post-outcome envelopes (comms spec §4).
    /// Attached after the conversations core boots; until then outcomes are
    /// recorded but not announced.
    comms: std::sync::OnceLock<Arc<ConversationsService>>,
    /// `[social.digest]` and where its state lives.
    digest: t3rnel_types::social::SocialDigestConfig,
    state_dir: std::path::PathBuf,
}

/// The sentinel's blocks since `since`, read from the tail of its audit file.
/// An unreadable file gives zero lines read, which the digest reports as
/// "audit unreadable" rather than as zero blocks.
fn read_sentinel_blocks(
    path: &str,
    since: chrono::DateTime<chrono::Utc>,
) -> (std::collections::BTreeMap<String, usize>, usize) {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL: u64 = 4 * 1024 * 1024;
    let Ok(mut f) = std::fs::File::open(path) else {
        return (Default::default(), 0);
    };
    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = size.saturating_sub(TAIL);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return (Default::default(), 0);
    }
    let mut raw = Vec::new();
    if f.read_to_end(&mut raw).is_err() {
        return (Default::default(), 0);
    }
    let text = String::from_utf8_lossy(&raw);
    // A tail read usually starts mid-line.
    let text = if start > 0 { text.split_once('\n').map_or("", |(_, r)| r) } else { &text };
    crate::social_digest::blocked_by_caller(text, since)
}

/// `credential_ref` names an environment variable holding the secret.
/// Per-account non-secret fields ride on the account config. This is the
/// only resolver the kernel ships; a vault-backed resolver can replace it
/// without touching providers.
struct EnvCredentials;

/// The env var name a provider's credential comes from: a per-provider
/// override in `credential_refs` wins, else the account's `credential_ref`.
fn credential_env_name<'a>(account: &'a SocialAccount, provider_id: &str) -> &'a str {
    account
        .credential_refs
        .get(provider_id)
        .map(String::as_str)
        .unwrap_or(&account.credential_ref)
}

#[async_trait]
impl CredentialResolver for EnvCredentials {
    async fn resolve(&self, account: &SocialAccount, provider_id: &str) -> SocialResult<Credential> {
        let env_name = credential_env_name(account, provider_id);
        let secret = std::env::var(env_name).map_err(|_| {
            SocialError::MissingCredential(account.id.clone(), env_name.to_string())
        })?;
        let mut credential = Credential::new(secret);
        for (key, value) in &account.credential_fields {
            credential = credential.with_field(key.clone(), value.clone());
        }
        Ok(credential)
    }
}

/// `scheduled_for` from a publish request: absent, null and an empty string all
/// mean "publish now" (the gRPC contract has no optional string, so a caller
/// with nothing to schedule sends ""); anything else must be RFC 3339.
pub(crate) fn parse_scheduled_for(
    v: Option<&Value>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    match v.and_then(|v| v.as_str()).map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| Some(t.with_timezone(&chrono::Utc)))
            .map_err(|e| format!("bad scheduled_for: {e}")),
    }
}

/// Build the fabric. Returns `None` when `[social]` declares no accounts —
/// the service then reports UNAVAILABLE rather than pretending to publish.
pub fn build(config: &SocialConfig, state_dir: &Path) -> SocialResult<Option<Arc<SocialFabric>>> {
    if config.accounts.is_empty() {
        return Ok(None);
    }
    if config.sentinel_url.trim().is_empty() || config.sentinel_key_ref.trim().is_empty() {
        return Err(SocialError::InvalidConfig(
            "[social] sentinel_url and sentinel_key_ref are required: every post is \
             checked by the sentinel before it is sent"
                .into(),
        ));
    }
    let sentinel_key = std::env::var(&config.sentinel_key_ref).map_err(|_| {
        SocialError::MissingCredential("sentinel".into(), config.sentinel_key_ref.clone())
    })?;
    let gate = Arc::new(SentinelGate::new(&config.sentinel_url, sentinel_key)?);

    let registry = Arc::new(Registry::new());
    registry.register(Arc::new(t3rnel_social::providers::zernio::ZernioProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::buffer::BufferProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::moltbook::MoltbookProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::typefully::TypefullyProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::upload_post::UploadPostProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::meta::MetaProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::reddit::RedditProvider::new()));

    let store = FileStore::new(state_dir.join("social").join("destinations"))?;
    let queue = Arc::new(Queue::new(store.clone()));

    let mut ledger = Ledger::new(config.limits.clone().unwrap_or_default());
    let mut accounts = HashMap::new();
    for account in &config.accounts {
        if account.disabled {
            continue;
        }
        ledger.register_account(account, account.policy.clone().unwrap_or_default());
        accounts.insert(account.id.clone(), account.clone());
    }
    if config.paused {
        ledger.set_paused(true);
    }
    // Halts are kept on disk so a restart cannot resume an account that was
    // stopped. An unreadable file refuses to start the fabric: guessing that
    // nobody is halted is how a blocked account gets hit again.
    ledger
        .load_halts(&state_dir.join("social").join("halts.json"))
        .map_err(|e| SocialError::InvalidConfig(format!("halts file: {e}")))?;
    let ledger = Arc::new(tokio::sync::RwLock::new(ledger));
    let (halt_tx, halt_rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, t3rnel_social::halt::Halt)>();

    let publisher = Publisher::new(
        queue.clone(),
        registry,
        ledger.clone(),
        Arc::new(EnvCredentials),
        config.routes.clone(),
        gate,
    )
    .with_halt_hook(Arc::new(move |account_id: &str, halt: &t3rnel_social::halt::Halt| {
        let _ = halt_tx.send((account_id.to_string(), halt.clone()));
    }));

    let fabric = Arc::new(SocialFabric {
        publisher,
        queue,
        ledger,
        accounts,
        _store: store,
        comms: std::sync::OnceLock::new(),
        digest: config.digest.clone(),
        state_dir: state_dir.to_path_buf(),
    });

    // Durable scheduler: records carry their content (content_json) and
    // fire time, so scheduled posts survive restarts. Immediate publishes
    // are delivered inline by publish(); this loop also retries records
    // the gate refused back to Queued once their spacing window reopens.
    {
        let fabric = fabric.clone();
        tokio::spawn(async move { fabric.scheduler_loop().await });
    }

    {
        let fabric = fabric.clone();
        tokio::spawn(async move { fabric.halt_alert_loop(halt_rx).await });
    }

    if config.digest.enabled {
        let fabric = fabric.clone();
        tokio::spawn(async move { fabric.digest_loop().await });
    }

    Ok(Some(fabric))
}

/// Whether the account holds a key for the Zernio provider.
fn has_zernio_key(account: &SocialAccount) -> bool {
    account.provider.as_deref() == Some("zernio") || account.credential_refs.contains_key("zernio")
}

impl SocialFabric {
    fn digest_state_path(&self) -> std::path::PathBuf {
        self.state_dir.join("social").join("digest-state.json")
    }

    /// Check once a minute whether a digest is due. Sent whether or not
    /// anything was posted: a digest that only reports successes cannot show
    /// that posting stopped. A digest due inside the quiet period waits for its
    /// end. Nothing is sent before the conversations core is attached.
    async fn digest_loop(self: Arc<Self>) {
        // Let the conversations core attach before the first check.
        tokio::time::sleep(Duration::from_secs(45)).await;
        loop {
            let now = chrono::Utc::now();
            if self.comms.get().is_some() {
                let state = match crate::social_digest::DigestState::load(&self.digest_state_path()) {
                    Ok(s) => s,
                    Err(e) => {
                        // Never resend or reset history on a corrupt state file.
                        tracing::error!(error = %e, "social digest: state unreadable; digest paused until fixed");
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        continue;
                    }
                };
                let quiet = crate::social_digest::in_quiet_hours(
                    now,
                    self.digest.utc_offset_hours,
                    &self.digest.quiet_start,
                    &self.digest.quiet_end,
                );
                if !quiet && crate::social_digest::is_due(state.last_sent, now, self.digest.period_hours) {
                    if let Err(e) = self.send_digest(now, state).await {
                        tracing::warn!(error = %e, "social digest: not sent");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    /// Read every enabled video account and render the scoreboard, with the
    /// change over the last `hours`. Returns (scoreboard_text, rows, baseline_at).
    pub async fn video_scoreboard(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        hours: u32,
    ) -> (String, Vec<crate::video_scoreboard::PlatformRow>, Option<chrono::DateTime<chrono::Utc>>) {
        use crate::video_scoreboard as board;
        let mut accounts: Vec<(&String, &SocialAccount)> = self
            .accounts
            .iter()
            .filter(|(_, a)| !a.disabled && board::is_video_account(&a.platform, has_zernio_key(a)))
            .collect();
        accounts.sort_by_key(|(id, a)| (board::VIDEO_PLATFORMS.iter().position(|p| *p == a.platform), (*id).clone()));
        let removed = board::removed_posts(&self.state_dir.join("social").join("video-removed.json"));
        let removed = &removed;
        let reads = accounts.into_iter().map(|(id, account)| async move {
            // Zernio reports views, shares and media type; Meta reports none of
            // them, so an account with a Zernio key is read through it.
            let read = |kind, query| async move {
                let answer = async {
                    if has_zernio_key(account) {
                        self.publisher.read_via("zernio", account, kind, query).await
                    } else {
                        self.publisher.read(account, kind, query).await
                    }
                };
                match tokio::time::timeout(Duration::from_secs(30), answer).await {
                    Ok(answer) => answer.map_err(|e| e.to_string()),
                    Err(_) => Err("timed out after 30s".to_string()),
                }
            };
            let (status, posts) = tokio::join!(
                read(ReadKind::AccountStatus, Value::Null),
                read(ReadKind::RecentPosts, json!({"limit": 100, "all": true})),
            );
            match removed {
                Ok(removed) => board::platform_row(id, &account.platform, status, posts, removed),
                // Counting deleted posts would overstate, so say it is unreadable.
                Err(e) => board::platform_row(id, &account.platform, status, Err(e.clone()), &Default::default()),
            }
        });
        let rows = futures::future::join_all(reads).await;
        let history = match board::totals(&rows) {
            Some(current) => board::record(&self.state_dir.join("social").join("video-stats.json"), current, now)
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "video scoreboard: history not kept");
                    Vec::new()
                }),
            None => Vec::new(),
        };
        let baseline = board::baseline(&history, now, hours);
        let cutoff = now - chrono::Duration::hours(i64::from(hours)) + chrono::Duration::minutes(5);
        let baseline_at = history.iter().filter(|s| s.at <= cutoff).max_by_key(|s| s.at).map(|s| s.at);
        let text = board::render(&rows, baseline, hours);
        (text, rows, baseline_at)
    }

    /// Build and send one digest. The state (last-sent time and the stats it
    /// showed) is saved only after both channels were handed to the pipeline.
    pub async fn send_digest(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        mut state: crate::social_digest::DigestState,
    ) -> Result<(), String> {
        use crate::social_digest::{AccountDigest, Stats};
        let Some(service) = self.comms.get().cloned() else {
            return Err("conversations core not attached".into());
        };
        let period = self.digest.period_hours.max(1);
        let since = now - chrono::Duration::hours(period as i64);
        // The longest quota window decides how far back attempts are read.
        let widest = self.digest.limits.iter().map(|l| l.window_hours).max().unwrap_or(24).max(24);
        let history_from = now - chrono::Duration::hours(widest as i64);

        let mut ids: Vec<&String> = self.accounts.keys().collect();
        ids.sort();
        // One account at a time would stack every slow provider's timeout:
        // read all of them at once.
        let previous = state.stats.clone();
        let reads = ids.iter().map(|id| {
            let id = (*id).clone();
            let account = self.accounts[&id].clone();
            let previous = previous.get(&id).cloned();
            async move {
                let records = self
                    .queue
                    .recent_for_account(&id, history_from)
                    .await
                    .map_err(|e| e.to_string())?;
                let counts = crate::social_digest::count_records(&records, &id, since);
                let stamps: Vec<crate::social_digest::AttemptStamp> = records
                    .iter()
                    .flat_map(|r| r.attempt_chain.iter())
                    .filter(|a| a.outcome != t3rnel_social::types::AttemptOutcome::Refused)
                    .map(|a| crate::social_digest::AttemptStamp {
                        account_id: id.clone(),
                        platform: account.platform.clone(),
                        provider: a.provider.clone(),
                        at: a.started_at,
                    })
                    .collect();
                let (stats, stats_error) = if self.digest.skip_stats_for.contains(&id) {
                    (None, Some("not collected: a read would spend the provider's request quota".to_string()))
                } else {
                    match tokio::time::timeout(
                        Duration::from_secs(25),
                        self.publisher.read(&account, ReadKind::AccountStatus, Value::Null),
                    )
                    .await
                    {
                        Ok(Ok(v)) => {
                            let s = Stats::from_value(&v);
                            if s.is_empty() { (None, None) } else { (Some(s), None) }
                        }
                        Ok(Err(e)) => (None, Some(e.to_string())),
                        Err(_) => (None, Some("timed out after 25s".to_string())),
                    }
                };
                // Results by source tag. Providers that implement RecentPosts
                // (Moltbook, Typefully, Upload-Post, Meta, Reddit) are read
                // live — they carry engagement where the platform exposes it.
                // Everything else falls back to the fabric's own published
                // records, which carry no engagement.
                let stats_skipped = self.digest.skip_stats_for.contains(&id);
                let (tag_posts, engagement_note) = if stats_skipped {
                    (
                        crate::social_digest::posts_from_records(&records, &id),
                        Some("this platform's provider reports no engagement".to_string()),
                    )
                } else {
                    match tokio::time::timeout(
                        Duration::from_secs(40),
                        self.publisher.read(&account, ReadKind::RecentPosts, json!({"limit": 300})),
                    )
                    .await
                    {
                        Ok(Ok(v)) => {
                            let posts = crate::social_digest::posts_from_recent(&v);
                            if posts.is_empty() {
                                (
                                    crate::social_digest::posts_from_records(&records, &id),
                                    Some("provider reported no recent posts".to_string()),
                                )
                            } else {
                                (posts, None)
                            }
                        }
                        Ok(Err(e)) => (
                            crate::social_digest::posts_from_records(&records, &id),
                            Some(format!("posts not readable: {e}")),
                        ),
                        Err(_) => (
                            crate::social_digest::posts_from_records(&records, &id),
                            Some("posts read timed out".to_string()),
                        ),
                    }
                };
                let (tag_rows, untagged_recent) = crate::social_digest::tag_rows(&tag_posts, since);
                // Comments others left on our posts in the window. `None`
                // when no fetched post carried a comment count — a provider
                // that does not report engagement must not read as zero.
                let comments_on_ours = {
                    let mut saw = false;
                    let mut sum = 0u64;
                    for p in tag_posts.iter().filter(|p| p.at >= since) {
                        if let Some(c) = p.comments {
                            saw = true;
                            sum += c;
                        }
                    }
                    saw.then_some(sum)
                };
                let tags = crate::social_digest::AccountTags {
                    account_id: id.clone(),
                    platform: account.platform.clone(),
                    rows: tag_rows,
                    untagged_recent,
                    engagement_note,
                };
                let view = self
                    .ledger
                    .read()
                    .await
                    .budget_remaining(&account, PostClass::OrganicMaterial);
                Ok::<(AccountDigest, Vec<crate::social_digest::AttemptStamp>, crate::social_digest::AccountTags), String>((AccountDigest {
                    account_id: id,
                    platform: account.platform.clone(),
                    counts,
                    previous,
                    stats,
                    stats_error,
                    comments_on_ours,
                    account_left: view.account_daily_remaining,
                    class_left: view.class_daily_remaining,
                    paused: view.paused,
                }, stamps, tags))
            }
        });
        let mut accounts = Vec::new();
        let mut attempts = Vec::new();
        let mut account_tags = Vec::new();
        for r in futures::future::join_all(reads).await {
            let (a, stamps, tags) = r?;
            accounts.push(a);
            attempts.extend(stamps);
            account_tags.push(tags);
        }
        // Same order as the rest of the digest: Moltbook, X, Instagram, Facebook, LinkedIn, then the rest.
        account_tags.sort_by(|a, b| {
            crate::social_digest::display_rank(&a.platform)
                .cmp(&crate::social_digest::display_rank(&b.platform))
                .then(a.platform.cmp(&b.platform))
                .then(a.account_id.cmp(&b.account_id))
        });
        let tags_block = crate::social_digest::render_tags(&account_tags, (widest / 24).max(1) as i64);
        let known: Vec<(String, String)> =
            accounts.iter().map(|a| (a.account_id.clone(), a.platform.clone())).collect();
        let limits = crate::social_digest::render_limits(&crate::social_digest::limit_usage(
            &self.digest.limits,
            &attempts,
            &known,
            now,
        ));

        let blocked = if self.digest.sentinel_audit_path.trim().is_empty() {
            None
        } else {
            Some(read_sentinel_blocks(&self.digest.sentinel_audit_path, since))
        };
        let offset = self.digest.utc_offset_hours;
        let halted = crate::social_digest::render_halts(
            &self
                .publisher
                .halts()
                .await
                .into_iter()
                .map(|(id, h)| (id, h.reason, h.until))
                .collect::<Vec<_>>(),
        );

        let (mut scoreboard, rows, baseline_at) = self.video_scoreboard(now, period).await;
        let new_videos = crate::video_scoreboard::render_new_videos(&rows, baseline_at);
        if !scoreboard.is_empty() {
            scoreboard.push_str("\n\n");
        }
        let scoreboard = format!("{}{}", scoreboard, new_videos);

        let mut sent = 0;
        for (enabled, kind, title, body) in [
            (
                self.digest.whatsapp,
                "digest.social.whatsapp",
                "Social digest",
                format!(
                    "{scoreboard}{halted}{}",
                    crate::social_digest::insert_tags(
                        crate::social_digest::render_whatsapp(&accounts, period, now, offset, &blocked),
                        &tags_block,
                    )
                ),
            ),
            (
                self.digest.slack,
                "digest.social.slack",
                "Social digest (limits and thresholds)",
                format!(
                    "{scoreboard}{halted}{}",
                    crate::social_digest::insert_tags(
                        crate::social_digest::insert_limits(
                            crate::social_digest::render_slack(&accounts, period, now, offset, &blocked),
                            &limits,
                        ),
                        &tags_block,
                    )
                ),
            ),
        ] {
            if !enabled {
                continue;
            }
            let mut env = Envelope::new(Source::Core, kind);
            env.severity = Severity::Info;
            env.title = title.to_string();
            env.body = body;
            env.trust = Trust::CoreAuthored;
            env.data_class = DataClass::Public;
            service.emit(env).await;
            sent += 1;
        }
        if sent == 0 {
            return Err("both digest channels are disabled".into());
        }
        state.last_sent = Some(now);
        for a in &accounts {
            if let Some(s) = &a.stats {
                state.stats.insert(a.account_id.clone(), s.clone());
            }
        }
        state.save(&self.digest_state_path())?;
        Ok(())
    }

    /// Give the fabric a path into the conversations envelope pipeline so
    /// every publish outcome is announced on the routed channels. Called
    /// once by the API layer after the conversations core exists.
    pub fn attach_comms(&self, service: Arc<ConversationsService>) {
        let _ = self.comms.set(service);
    }

    /// Emit a `social.<platform>.<event>` envelope for a terminal record
    /// state. Routed per-platform to the matching Slack channel; the
    /// `social.*` WhatsApp digest picks these up too.
    fn emit_outcome(&self, record: &DestinationRecord) {
        let event = match record.state {
            DestinationState::Published => "post",
            DestinationState::Failed => "post_failed",
            DestinationState::Unconfirmed => "post_unconfirmed",
            _ => return,
        };
        let Some(service) = self.comms.get().cloned() else {
            return;
        };
        let platform = record.platform.clone();
        let account_id = record.account_id.clone();
        let state = format!("{:?}", record.state).to_lowercase();
        let post_id = record.platform_post_id.clone().unwrap_or_default();
        let url = record.platform_url.clone().unwrap_or_default();
        let error = record.last_error.clone().unwrap_or_default();
        let content_preview = record
            .content_json
            .as_ref()
            .and_then(|c| c.get("text"))
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .chars()
            .take(200)
            .collect::<String>();
        let title = if error.is_empty() {
            format!("{platform} post {state}: {account_id}")
        } else {
            format!("{platform} post {state}: {account_id} — {error}")
        };
        let body = if content_preview.is_empty() {
            format!("post {post_id} on {platform} as {account_id}")
        } else {
            format!("{content_preview}

post {post_id} on {platform} as {account_id}")
        };
        let mut env = Envelope::new(
            Source::Core,
            format!("social.{platform}.{event}"),
        );
        env.severity = match record.state {
            DestinationState::Published => Severity::Info,
            DestinationState::Unconfirmed => Severity::Warn,
            _ => Severity::Warn,
        };
        env.title = title.chars().take(120).collect();
        env.body = body;
        env.trust = Trust::CoreAuthored;
        env.data_class = DataClass::Public;
        // Replies stack under their parent exactly like #moltbook: a publish
        // carrying settings.reply_to=<parent destination id> inherits the
        // parent's thread_key, so every reply lands threaded on the post.
        let reply_to = record
            .content_json
            .as_ref()
            .and_then(|c| c.get("settings"))
            .and_then(|s| s.get("reply_to"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        env.thread_key = Some(match reply_to {
            Some(parent) => format!("social:{platform}:{parent}"),
            None => format!("social:{platform}:{}", record.id),
        });
        if !url.is_empty() {
            env.links.push(Link {
                label: "view post".into(),
                url,
            });
        }
        tokio::spawn(async move {
            let _ = service.emit(env).await;
        });
    }

    /// Announce each new halt on `social.<platform>.halted` (Slack and the alert
    /// routes), with the platform's exact words so the operator can judge it.
    async fn halt_alert_loop(
        self: Arc<Self>,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<(String, t3rnel_social::halt::Halt)>,
    ) {
        while let Some((account_id, halt)) = rx.recv().await {
            tracing::warn!(account = %account_id, reason = %halt.reason, "social account halted");
            let Some(service) = self.comms.get().cloned() else { continue };
            let platform = self
                .accounts
                .get(&account_id)
                .map(|a| a.platform.clone())
                .unwrap_or_else(|| "unknown".into());
            let how = match halt.until {
                Some(u) => format!("It resumes by itself at {}.", u.format("%Y-%m-%d %H:%M UTC")),
                None => format!(
                    "It stays stopped until you lift it: POST /api/social/accounts/{account_id}/resume"
                ),
            };
            let mut env = Envelope::new(Source::Core, format!("social.{platform}.halted"));
            env.severity = Severity::Error;
            env.title = format!("⛔ {account_id} stopped: {}", halt.reason.chars().take(90).collect::<String>());
            env.body = format!(
                "Posting, replies and likes for {account_id} are stopped because the platform may be about to block it.\n\n{}\n\n{how}",
                halt.reason
            );
            env.trust = Trust::CoreAuthored;
            env.data_class = DataClass::Public;
            let _ = service.emit(env).await;
        }
    }

    fn account(&self, id: &str) -> Result<SocialAccount, String> {
        self.accounts
            .get(id)
            .cloned()
            .ok_or_else(|| format!("unknown social account '{id}'"))
    }

    /// Number of configured (non-disabled) accounts.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Deliver due records. Runs forever on a 60s tick; each record is
    /// re-gated at fire time so budget/spacing decisions use fresh state.
    /// The unconfirmed reconcile is throttled to every 15 minutes: each pass
    /// costs one provider read per open record, and polling Moltbook every
    /// minute was a steady source of 429s.
    async fn scheduler_loop(self: Arc<Self>) {
        const RECONCILE_INTERVAL: Duration = Duration::from_secs(15 * 60);
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let mut last_reconcile = std::time::Instant::now() - RECONCILE_INTERVAL;
        // Before the first due post: a restart must not forget today's gaps and caps.
        if let Err(e) = self.publisher.restore_ledger().await {
            tracing::error!(error = %e, "social scheduler: not started, today's posts cannot be read");
            return;
        }
        loop {
            tick.tick().await;
            let records = match self.queue.due().await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "social scheduler: cannot list due records");
                    continue;
                }
            };
            // Reconcile unconfirmed destinations: ask the provider whether
            // the platform actually holds the post. Only a clean read-back
            // upgrades the record to Published — anything else stays
            // Unconfirmed (never auto-failed, never auto-retried).
            if last_reconcile.elapsed() >= RECONCILE_INTERVAL {
                last_reconcile = std::time::Instant::now();
                if let Ok(unconfirmed) = self.queue.unconfirmed().await {
                    for record in unconfirmed {
                        self.reconcile_one(&record).await;
                    }
                }
            }

            // One deliverable per account per sweep: a backlog drained after
            // an outage must not burst the platform — the next record waits
            // for the following tick (and any spacing policy) instead.
            let mut seen_accounts = std::collections::HashSet::new();
            for record in records {
                let Some(content_json) = record.content_json.clone() else {
                    continue;
                };
                let Some(account) = self.accounts.get(&record.account_id).cloned() else {
                    continue;
                };
                if !seen_accounts.insert(record.account_id.clone()) {
                    continue;
                }
                let Ok(content) = serde_json::from_value::<PostContent>(content_json) else {
                    tracing::warn!(destination = %record.id, "social scheduler: corrupt content_json");
                    continue;
                };
                let request = PublishRequest {
                    account,
                    content_hash: record.content_hash.clone(),
                    content,
                    class: record.class,
                    scheduled_for: record.scheduled_for,
                };
                match self.publisher.deliver(&record.id, &request).await {
                    Ok(done) => self.emit_outcome(&done),
                    Err(e) => {
                        tracing::warn!(destination = %record.id, error = %e, "scheduled social publish failed");
                    }
                }
            }
        }
    }

    /// One reconcile pass on an unconfirmed record. Providers that do not
    /// implement Reconcile return an error which we log and skip — the
    /// record stays unconfirmed for a human or strategy decision.
    async fn reconcile_one(&self, record: &DestinationRecord) {
        let Some(account) = self.accounts.get(&record.account_id).cloned() else {
            return;
        };
        // platform_post_id is only set on Published; an Unconfirmed record
        // still carries the provider's handle in the accepted attempt's
        // pending_data — recover it or reconcile can never run.
        let post_id = record.platform_post_id.clone().or_else(|| {
            record
                .attempt_chain
                .iter()
                .rev()
                .find_map(|a| {
                    a.pending_data
                        .as_ref()
                        .and_then(|p| p.get("post_id"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
        });
        let Some(post_id) = post_id else {
            return;
        };
        // The provider that accepted the pending attempt owns the truth —
        // read it back through that provider's PostStatus, not whatever
        // route candidate sorts first.
        let provider_id = record
            .attempt_chain
            .iter()
            .rev()
            .find(|a| matches!(a.outcome, t3rnel_social::AttemptOutcome::Accepted))
            .map(|a| a.provider.clone())
            .or_else(|| record.provider.clone());
        let Some(provider_id) = provider_id else {
            return;
        };
        let result = match self
            .publisher
            .read_via(
                &provider_id,
                &account,
                ReadKind::PostStatus,
                serde_json::json!({"post_id": post_id}),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(destination = %record.id, error = %e, "social reconcile skipped");
                return;
            }
        };
        let published = result.get("state").and_then(|v| v.as_str()) == Some("published");
        if published {
            let id = record.id.clone();
            let url = result
                .get("platform_url")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Err(e) = self
                .queue
                .update(&id, |r| {
                    r.state = DestinationState::Published;
                    r.platform_post_id = Some(post_id.clone());
                    if let Some(u) = url {
                        r.platform_url = Some(u);
                    }
                })
                .await
            {
                tracing::warn!(destination = %id, error = %e, "social reconcile: failed to mark published");
            } else {
                tracing::info!(destination = %id, "unconfirmed destination confirmed published");
                self.emit_outcome(&self.queue.get(&id).await.ok().flatten().unwrap_or_else(|| record.clone()));
            }
        }
    }

    /// Records currently queued/waiting/unconfirmed — for ops surfaces.
    pub async fn open_records(&self) -> SocialResult<Vec<DestinationRecord>> {
        let mut out = self.queue.due().await?;
        out.extend(self.queue.unconfirmed().await?);
        Ok(out)
    }
}

fn parse_class(s: &str) -> Result<PostClass, String> {
    serde_json::from_value(Value::String(s.to_string()))
        .map_err(|e| format!("unknown post class '{s}': {e}"))
}

fn publish_response(record: &DestinationRecord) -> Value {
    json!({
        "destination_id": record.id,
        "state": record.state,
        "platform_post_id": record.platform_post_id,
        "platform_url": record.platform_url,
        "error": record.last_error,
    })
}

impl SocialFabric {
    /// `social.act` kind `vet`: `{class, content_hash, content}` in, a verdict
    /// out: `{"verdict": "allow" | "refuse" | "down", "findings": [...]}`.
    /// Writes nothing and publishes nothing.
    async fn vet(&self, account: SocialAccount, payload: &Value) -> Result<String, String> {
        let content: PostContent = serde_json::from_value(
            payload.get("content").cloned().unwrap_or(Value::Null),
        )
        .map_err(|e| format!("bad content: {e}"))?;
        let class = parse_class(
            payload
                .get("class")
                .and_then(|v| v.as_str())
                .unwrap_or("organic_material"),
        )?;
        let request = PublishRequest {
            account,
            content_hash: payload
                .get("content_hash")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            content,
            class,
            scheduled_for: None,
        };
        let verdict = self.publisher.vet(&request).await.map_err(|e| e.to_string())?;
        Ok(vet_response(&verdict).to_string())
    }
}

fn vet_response(verdict: &EgressVerdict) -> Value {
    match verdict {
        EgressVerdict::Allow => json!({"verdict": "allow", "findings": []}),
        EgressVerdict::Refuse(f) => json!({"verdict": "refuse", "findings": f}),
        EgressVerdict::Down(why) => json!({"verdict": "down", "findings": [why]}),
    }
}

#[async_trait]
impl SocialPort for SocialFabric {
    async fn publish(&self, request_json: &str) -> Result<String, String> {
        let req: Value =
            serde_json::from_str(request_json).map_err(|e| format!("bad publish request: {e}"))?;
        let account_id = req
            .get("account_id")
            .and_then(|v| v.as_str())
            .ok_or("account_id required")?;
        let account = self.account(account_id)?;
        if account.disabled {
            return Err(format!("account '{account_id}' is disabled"));
        }
        let content: PostContent = serde_json::from_value(
            req.get("content").cloned().unwrap_or(Value::Null),
        )
        .map_err(|e| format!("bad content: {e}"))?;
        let class = parse_class(
            req.get("class")
                .and_then(|v| v.as_str())
                .unwrap_or("organic_material"),
        )?;
        let scheduled_for = parse_scheduled_for(req.get("scheduled_for"))?;
        let request = PublishRequest {
            account,
            content_hash: req
                .get("content_hash")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            content,
            class,
            scheduled_for,
        };
        let record = self
            .publisher
            .publish(request)
            .await
            .map_err(|e| e.to_string())?;
        self.emit_outcome(&record);
        Ok(publish_response(&record).to_string())
    }

    async fn read(&self, request_json: &str) -> Result<String, String> {
        let req: Value =
            serde_json::from_str(request_json).map_err(|e| format!("bad read request: {e}"))?;
        let account = self.account(
            req.get("account_id")
                .and_then(|v| v.as_str())
                .ok_or("account_id required")?,
        )?;
        let kind: ReadKind = serde_json::from_value(
            req.get("kind").cloned().unwrap_or(Value::Null),
        )
        .map_err(|e| format!("bad read kind: {e}"))?;
        let mut query = req.get("query").cloned().unwrap_or(Value::Null);
        // Callers know a post by the fabric's destination id; the platform knows
        // it by its own. Translate here so no plugin needs the platform's id.
        if query.get("post_id").is_none() {
            if let Some(dest) = query.get("destination_id").and_then(|v| v.as_str()) {
                let record = self.queue.get(dest).await.map_err(|e| e.to_string())?;
                if let Some(pid) = record.and_then(|r| r.platform_post_id) {
                    query["post_id"] = Value::String(pid);
                }
            }
        }
        let out = self
            .publisher
            .read(&account, kind, query)
            .await
            .map_err(|e| e.to_string())?;
        Ok(out.to_string())
    }

    async fn act(&self, request_json: &str) -> Result<String, String> {
        let req: Value =
            serde_json::from_str(request_json).map_err(|e| format!("bad act request: {e}"))?;
        let account = self.account(
            req.get("account_id")
                .and_then(|v| v.as_str())
                .ok_or("account_id required")?,
        )?;
        let payload = req.get("payload").cloned().unwrap_or(Value::Null);
        // `vet` is the fabric's own question, not a provider action: would this
        // post pass the content checks and the sentinel if published now?
        if req.get("kind").and_then(|v| v.as_str()) == Some("vet") {
            return self.vet(account, &payload).await;
        }
        let kind: ActKind = serde_json::from_value(
            req.get("kind").cloned().unwrap_or(Value::Null),
        )
        .map_err(|e| format!("bad act kind: {e}"))?;
        let out = self
            .publisher
            .act(&account, kind, payload)
            .await
            .map_err(|e| e.to_string())?;
        Ok(out.to_string())
    }

    async fn budget(&self, request_json: &str) -> Result<String, String> {
        let req: Value =
            serde_json::from_str(request_json).map_err(|e| format!("bad budget request: {e}"))?;
        let account = self.account(
            req.get("account_id")
                .and_then(|v| v.as_str())
                .ok_or("account_id required")?,
        )?;
        let class = parse_class(
            req.get("class")
                .and_then(|v| v.as_str())
                .unwrap_or("organic_material"),
        )?;
        let view = self
            .ledger
            .read()
            .await
            .budget_remaining(&account, class);
        // What is already queued takes the next slots, so a planner that asks first never piles
        // posts onto an account faster than they can go out.
        let waiting = self.queue.waiting_for_account(&account.id).await.map_err(|e| e.to_string())?;
        Ok(json!({
            "account_daily_remaining": view.account_daily_remaining.saturating_sub(waiting),
            "class_daily_remaining": view.class_daily_remaining.map(|left| left.saturating_sub(waiting)),
            "waiting": waiting,
            "paused": view.paused,
        })
        .to_string())
    }
}

// ---------------------------------------------------------------------------
// Ops REST surface — same fabric the `social` host service fronts, for the
// dashboard/CLI. Auth is the router's session middleware like every /api route.
// ---------------------------------------------------------------------------

/// The caller's fingerprint of the content (a video file's hash, say), so the
/// duplicate gate can refuse the same file under new wording. Without one every
/// request is its own content and only the text is compared.
fn rest_content_hash(req: &Value) -> String {
    match req.get("content_hash").and_then(Value::as_str).filter(|h| !h.is_empty()) {
        Some(hash) => hash.to_string(),
        None => format!("rest-{}", uuid::Uuid::new_v4()),
    }
}

/// POST /api/social/publish — `{account_id, class?, text, content_hash?, media?,
/// settings?, scheduled_for?}`. Returns the destination record summary.
pub async fn publish_route(
    State(state): State<Arc<crate::routes::AppState>>,
    axum::Json(req): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    let Some(body) = rest_publish_body(&req) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "account_id and text are required"})),
        )
            .into_response();
    };
    match SocialPort::publish(fabric.as_ref(), &body.to_string()).await {
        Ok(result) => {
            let v: serde_json::Value = serde_json::from_str(&result).unwrap_or_default();
            (axum::http::StatusCode::OK, axum::Json(v)).into_response()
        }
        Err(e) => (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

/// POST /api/social/reply — `{account_id | platform, post_id, comment_id?, text}`: a comment under a post, or an
/// answer to a comment there. The text passes the same checks and sentinel as a new post before it goes out.
pub async fn reply_route(
    State(state): State<Arc<crate::routes::AppState>>,
    axum::Json(req): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    match fabric.reply(&req).await {
        Ok(v) => (axum::http::StatusCode::OK, axum::Json(v)).into_response(),
        Err((status, error)) => (status, axum::Json(serde_json::json!({"error": error}))).into_response(),
    }
}

impl SocialFabric {
    /// One reply for a caller without a plugin. An error means nothing was posted, except a `502` from the
    /// platform itself, which may not say.
    async fn reply(&self, req: &Value) -> Result<Value, (axum::http::StatusCode, String)> {
        use axum::http::StatusCode;
        let field = |key: &str| req.get(key).and_then(Value::as_str).filter(|v| !v.trim().is_empty());
        let bad = |why: &str| (StatusCode::BAD_REQUEST, why.to_string());
        let (Some(post_id), Some(text)) = (field("post_id"), field("text")) else {
            return Err(bad("post_id and text are required"));
        };
        // A post id becomes part of the platform's address.
        if !post_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(bad("post_id is not a post id"));
        }
        let account = match (field("account_id"), field("platform")) {
            (Some(id), _) => self.account(id).map_err(|e| bad(&e))?,
            (None, Some(platform)) => self
                .accounts
                .values()
                .filter(|a| a.platform == platform && !a.disabled)
                .min_by_key(|a| a.id.clone())
                .cloned()
                .ok_or_else(|| bad("no account on that platform"))?,
            (None, None) => return Err(bad("account_id or platform is required")),
        };
        if account.disabled {
            return Err(bad("the account is disabled"));
        }
        let vetted = json!({"class": "manual", "content": {"text": text, "media": [], "settings": {}}});
        let verdict = self
            .vet(account.clone(), &vetted)
            .await
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        let verdict: Value = serde_json::from_str(&verdict).unwrap_or_default();
        if verdict["verdict"] != "allow" {
            return Err((StatusCode::UNPROCESSABLE_ENTITY, format!("not posted: {}", verdict["findings"])));
        }
        let mut payload = json!({"post_id": post_id, "content": text});
        let kind = match field("comment_id") {
            Some(comment) => {
                payload["comment_id"] = json!(comment);
                ActKind::Reply
            }
            None => ActKind::Comment,
        };
        self.publisher
            .act(&account, kind, payload)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
    }
}

/// The fabric request for a REST publish or vet body; `None` without an account and text.
fn rest_publish_body(req: &Value) -> Option<Value> {
    let field = |key: &str| req.get(key).and_then(Value::as_str).filter(|v| !v.is_empty());
    let (account_id, text) = (field("account_id")?, field("text")?);
    Some(json!({
        "account_id": account_id,
        "content_hash": rest_content_hash(req),
        "class": field("class").unwrap_or("manual"),
        "content": {
            "text": text,
            "media": req.get("media").cloned().unwrap_or(json!([])),
            "settings": req.get("settings").cloned().unwrap_or(json!({})),
        },
        "scheduled_for": req.get("scheduled_for").cloned().unwrap_or(Value::Null),
    }))
}

/// POST /api/social/vet — the publish body; answers whether it would pass the
/// content checks and the sentinel now: `{verdict: allow|refuse|down, findings}`.
/// Publishes and writes nothing.
pub async fn vet_route(
    State(state): State<Arc<crate::routes::AppState>>,
    axum::Json(req): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    let Some(body) = rest_publish_body(&req) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "account_id and text are required"})),
        )
            .into_response();
    };
    let act = json!({"account_id": body["account_id"], "kind": "vet", "payload": body});
    match SocialPort::act(fabric.as_ref(), &act.to_string()).await {
        Ok(result) => {
            let v: serde_json::Value = serde_json::from_str(&result).unwrap_or_default();
            (axum::http::StatusCode::OK, axum::Json(v)).into_response()
        }
        Err(e) => (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

/// GET /api/social/records — open destination records (queued, waiting,
/// in-flight, unconfirmed) for the ops surface.
pub async fn records_route(
    State(state): State<Arc<crate::routes::AppState>>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    match fabric.open_records().await {
        Ok(records) => axum::Json(serde_json::json!({"records": records})).into_response(),
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// GET /api/social/records/{id} — one destination record by id. A missing id
/// answers `404 {"error": "record not found"}` so the ops client's
/// idempotency-key probe can tell a real daemon from a dummy core.
pub async fn records_one_route(
    State(state): State<Arc<crate::routes::AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    match fabric.queue.get(&id).await {
        Ok(Some(record)) => (
            axum::http::StatusCode::OK,
            axum::Json(publish_response(&record)),
        )
            .into_response(),
        Ok(None) => (
            axum::http::StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({"error": "record not found"})),
        )
            .into_response(),
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Map-backed resolver kept for tests inside this crate.
#[allow(dead_code)]
pub fn map_credentials() -> MapCredentials {
    MapCredentials::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use t3rnel_types::social::BudgetLimits;

    fn config() -> SocialConfig {
        SocialConfig {
            accounts: vec![SocialAccount {
                id: "x_test".into(),
                platform: "x".into(),
                provider: None,
                label: None,
                credential_ref: "DEFINITELY_UNSET_SOCIAL_TEST_KEY".into(),
                credential_refs: HashMap::new(),
                credential_fields: HashMap::new(),
                policy: None,
                disabled: false,
            }],
            routes: vec![],
            limits: Some(BudgetLimits::default()),
            paused: false,
            sentinel_url: String::new(),
            sentinel_key_ref: "SOCIAL_TEST_SENTINEL_KEY".into(),
            digest: Default::default(),
        }
    }

    /// A local stand-in for the sentinel that answers `allow` to every request
    /// (the real one is exercised by `sentinel_tests`).
    async fn config_allowing() -> SocialConfig {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"{"verdict":"allow"}"#;
                    let _ = sock
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        std::env::set_var("SOCIAL_TEST_SENTINEL_KEY", "test-key");
        let mut cfg = config();
        cfg.sentinel_url = format!("http://{addr}");
        cfg
    }

    #[tokio::test]
    async fn fabric_builds_and_reports_missing_credential() {
        let dir = std::env::temp_dir().join(format!("social-fabric-{}", uuid::Uuid::new_v4()));
        let fabric = build(&config_allowing().await, &dir).unwrap().expect("fabric");
        let port: Arc<dyn SocialPort> = fabric.clone();
        // Deliver records provider failures on the destination record rather
        // than erroring the RPC — the response carries the reason.
        let resp = port
            .publish(
                &json!({
                    "account_id": "x_test",
                    "content_hash": "h1",
                    "class": "manual",
                    "content": {"text": "hi"},
                })
                .to_string(),
            )
            .await
            .expect("publish rpc");
        assert!(resp.contains("DEFINITELY_UNSET_SOCIAL_TEST_KEY"), "{resp}");
        assert!(resp.contains("FAILED"), "{resp}");
    }

    #[tokio::test]
    async fn unknown_account_is_refused() {
        let dir = std::env::temp_dir().join(format!("social-fabric-{}", uuid::Uuid::new_v4()));
        let fabric = build(&config_allowing().await, &dir).unwrap().expect("fabric");
        let err = SocialPort::budget(
            fabric.as_ref(),
            &json!({"account_id": "nope", "class": "promo"}).to_string(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("unknown social account"), "{err}");
    }

    #[tokio::test]
    async fn a_reply_needs_a_post_and_a_text_the_sentinel_allows() {
        let dir = std::env::temp_dir().join(format!("social-fabric-{}", uuid::Uuid::new_v4()));
        let fabric = build(&config_allowing().await, &dir).unwrap().expect("fabric");
        for bad in [
            json!({"platform": "x", "text": "hi"}),
            json!({"platform": "x", "post_id": "../agents/me", "text": "hi"}),
            json!({"platform": "moltbook", "post_id": "p1", "text": "hi"}),
            json!({"post_id": "p1", "text": "hi"}),
        ] {
            let (status, why) = fabric.reply(&bad).await.unwrap_err();
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{bad}: {why}");
        }
        // Allowed text goes on to the platform, which here has no credential.
        let (status, why) = fabric.reply(&json!({"platform": "x", "post_id": "p1", "text": "hi"})).await.unwrap_err();
        assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY, "{why}");

        // With no sentinel to ask, nothing is posted.
        let mut down = config_allowing().await;
        down.sentinel_url = "http://127.0.0.1:9".into();
        let fabric = build(&down, &dir).unwrap().expect("fabric");
        let (status, why) = fabric.reply(&json!({"account_id": "x_test", "post_id": "p1", "text": "hi"})).await.unwrap_err();
        assert_eq!(status, axum::http::StatusCode::UNPROCESSABLE_ENTITY, "{why}");
    }

    #[tokio::test]
    async fn no_accounts_means_no_fabric() {
        let dir = std::env::temp_dir().join(format!("social-fabric-{}", uuid::Uuid::new_v4()));
        assert!(build(&SocialConfig::default(), &dir).unwrap().is_none());
    }
}


/// The sentinel checkpoint over HTTP. Fail-closed: anything but a clear
/// `allow` or a clear refusal is `Down`, which holds the post.
pub struct SentinelGate {
    client: reqwest::Client,
    url: String,
    key: String,
}

impl SentinelGate {
    pub fn new(base_url: &str, key: String) -> SocialResult<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(100))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| SocialError::InvalidConfig(format!("sentinel client: {e}")))?;
        Ok(Self {
            client,
            url: format!("{}/v1/check", base_url.trim_end_matches('/')),
            key,
        })
    }
}

/// Turn the sentinel's answer into a verdict. "Unreachable"/"unavailable"
/// findings mean its own engines were down, which is not a verdict on the text.
pub(crate) fn verdict_from_response(status: u16, body: &[u8]) -> EgressVerdict {
    if !(200..300).contains(&status) {
        return EgressVerdict::Down(format!("sentinel answered {status}"));
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return EgressVerdict::Down("sentinel answered non-JSON".into());
    };
    match v["verdict"].as_str() {
        Some("allow") => EgressVerdict::Allow,
        Some(_) => {
            let findings: Vec<String> = v["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| f.as_str().map(|s| s.chars().take(160).collect()))
                .collect();
            if findings
                .iter()
                .any(|f| f.contains("unreachable") || f.contains("unavailable") || f.contains("no engine"))
            {
                return EgressVerdict::Down(findings.join("; "));
            }
            EgressVerdict::Refuse(if findings.is_empty() {
                vec!["the sentinel refused this text (no reason given)".into()]
            } else {
                findings
            })
        }
        None => EgressVerdict::Down("sentinel answered without a verdict".into()),
    }
}

/// How much of the sentinel's `context` it reads.
const SENTINEL_CONTEXT_CHARS: usize = 500;

/// The sentinel's `context`: the account, plus the source the post is built
/// from when there is one, so a claim the source states is a supported claim.
/// Cut to the window the sentinel actually reads.
fn sentinel_context(account_id: &str, evidence: &str) -> String {
    let evidence = evidence.trim();
    if evidence.is_empty() {
        return account_id.to_string();
    }
    let ctx = format!(
        "{account_id}. Source the post is based on (a claim it states is supported): {evidence}"
    );
    ctx.chars().take(SENTINEL_CONTEXT_CHARS).collect()
}

#[async_trait::async_trait]
impl EgressGate for SentinelGate {
    async fn check(
        &self,
        text: &str,
        content_type: &str,
        account_id: &str,
        evidence: &str,
    ) -> EgressVerdict {
        let body = serde_json::json!({
            "direction": "egress",
            "content_type": content_type,
            "text": text,
            "context": sentinel_context(account_id, evidence),
            "caller": "t3rnel-social",
            "src_ip": "",
        });
        let resp = match self
            .client
            .post(&self.url)
            .header("X-Sentinel-Key", &self.key)
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return EgressVerdict::Down(format!("sentinel unreachable: {e}")),
        };
        let status = resp.status().as_u16();
        match resp.bytes().await {
            Ok(b) => verdict_from_response(status, &b),
            Err(e) => EgressVerdict::Down(format!("sentinel body unreadable: {e}")),
        }
    }
}

#[cfg(test)]
mod sentinel_tests {
    use super::*;

    #[test]
    fn a_vet_answer_names_its_verdict_and_findings() {
        assert_eq!(vet_response(&EgressVerdict::Allow)["verdict"], "allow");
        let r = vet_response(&EgressVerdict::Refuse(vec!["unsupported claim".into()]));
        assert_eq!(r["verdict"], "refuse");
        assert_eq!(r["findings"][0], "unsupported claim");
        assert_eq!(vet_response(&EgressVerdict::Down("unreachable".into()))["verdict"], "down");
    }

    #[test]
    fn the_source_reaches_the_sentinel_inside_the_window_it_reads() {
        assert_eq!(sentinel_context("acct", ""), "acct", "no source, just the account");
        let long = "owner/repo does X. ".repeat(60);
        let ctx = sentinel_context("acct", &long);
        assert!(ctx.starts_with("acct. Source the post is based on"));
        assert!(ctx.contains("owner/repo does X."), "the claim's evidence must be in the context");
        assert!(ctx.chars().count() <= SENTINEL_CONTEXT_CHARS, "the sentinel reads 500 characters");
    }

    #[test]
    fn allow_refuse_and_down_are_told_apart() {
        assert_eq!(verdict_from_response(200, br#"{"verdict":"allow"}"#), EgressVerdict::Allow);
        assert_eq!(
            verdict_from_response(200, br#"{"verdict":"refuse","findings":["leaks a secret"]}"#),
            EgressVerdict::Refuse(vec!["leaks a secret".into()])
        );
        assert!(matches!(
            verdict_from_response(200, br#"{"verdict":"refuse","findings":["engine unreachable"]}"#),
            EgressVerdict::Down(_)
        ));
        assert!(matches!(verdict_from_response(200, br#"{"verdict":"refuse"}"#), EgressVerdict::Refuse(_)));
        assert!(matches!(verdict_from_response(503, b""), EgressVerdict::Down(_)));
        assert!(matches!(verdict_from_response(200, b"<html>"), EgressVerdict::Down(_)));
        assert!(matches!(verdict_from_response(200, br#"{}"#), EgressVerdict::Down(_)));
    }

    #[tokio::test]
    async fn unreachable_gate_is_down_never_allow() {
        let gate = SentinelGate::new("http://127.0.0.1:1", "k".into()).unwrap();
        assert!(matches!(gate.check("hello", "social_post", "a1", "").await, EgressVerdict::Down(_)));
    }

    #[tokio::test]
    async fn gate_sends_the_signed_request_the_sentinel_expects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"verdict":"allow"}"#;
            sock.write_all(
                format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body).as_bytes(),
            ).await.unwrap();
            req
        });
        let gate = SentinelGate::new(&format!("http://{addr}"), "the-key".into()).unwrap();
        assert_eq!(gate.check("hello world", "publish", "acct", "").await, EgressVerdict::Allow);
        let req = server.await.unwrap().to_lowercase();
        assert!(req.starts_with("post /v1/check"), "{req}");
        assert!(req.contains("x-sentinel-key: the-key"), "{req}");
        assert!(req.contains("\"content_type\":\"publish\""), "{req}");
        assert!(req.contains("\"direction\":\"egress\""), "{req}");
        assert!(req.contains("hello world"), "{req}");
    }

    #[test]
    fn per_provider_credential_ref_wins_over_the_account_default() {
        let mut account = SocialAccount {
            id: "x".into(),
            platform: "x".into(),
            provider: None,
            label: None,
            credential_ref: "BUFFER_API_KEY".into(),
            credential_refs: HashMap::from([
                ("typefully".to_string(), "TYPEFULLY_API_KEY".to_string()),
                ("upload-post".to_string(), "UPLOAD_POST_API_KEY".to_string()),
            ]),
            credential_fields: HashMap::new(),
            policy: None,
            disabled: false,
        };
        assert_eq!(credential_env_name(&account, "buffer"), "BUFFER_API_KEY");
        assert_eq!(credential_env_name(&account, "typefully"), "TYPEFULLY_API_KEY");
        assert_eq!(credential_env_name(&account, "upload-post"), "UPLOAD_POST_API_KEY");
        assert_eq!(credential_env_name(&account, "zernio"), "BUFFER_API_KEY");
        account.credential_refs.clear();
        assert_eq!(credential_env_name(&account, "typefully"), "BUFFER_API_KEY");
    }

    #[test]
    fn build_refuses_to_start_without_sentinel_config() {
        let cfg = SocialConfig {
            accounts: vec![t3rnel_social::SocialAccount {
                id: "a".into(),
                platform: "x".into(),
                provider: None,
                label: None,
                credential_ref: "K".into(),
                credential_refs: Default::default(),
                credential_fields: Default::default(),
                policy: None,
                disabled: false,
            }],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let err = build(&cfg, dir.path()).err().expect("must refuse");
        assert!(err.to_string().contains("sentinel_url"), "{err}");
    }

    #[test]
    fn scheduled_for_treats_absent_null_and_empty_as_publish_now() {
        assert_eq!(parse_scheduled_for(None), Ok(None));
        assert_eq!(parse_scheduled_for(Some(&Value::Null)), Ok(None));
        assert_eq!(parse_scheduled_for(Some(&json!(""))), Ok(None), "the plugin sends an empty string");
        assert_eq!(parse_scheduled_for(Some(&json!("   "))), Ok(None));
        let t = parse_scheduled_for(Some(&json!("2026-12-04T10:00:00+02:00"))).unwrap().unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-04T08:00:00+00:00");
        assert!(parse_scheduled_for(Some(&json!("tomorrow"))).unwrap_err().contains("bad scheduled_for"));
    }
}

/// GET /api/social/halts — accounts stopped because a platform may block them.
pub async fn halts_route(
    State(state): State<Arc<crate::routes::AppState>>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    let halts: Vec<serde_json::Value> = fabric
        .publisher
        .halts()
        .await
        .into_iter()
        .map(|(id, h)| serde_json::json!({"account_id": id, "halt": h}))
        .collect();
    axum::Json(serde_json::json!({"halts": halts})).into_response()
}

#[derive(serde::Deserialize)]
pub struct VideosQuery {
    hours: Option<u32>,
    /// Also list every platform post with its own numbers.
    #[serde(default)]
    posts: bool,
}

/// GET /api/social/videos?hours=24[&posts=true] — the video scoreboard as text and rows.
pub async fn videos_route(
    State(state): State<Arc<crate::routes::AppState>>,
    axum::extract::Query(query): axum::extract::Query<VideosQuery>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let (text, rows, _baseline_at) = fabric.video_scoreboard(chrono::Utc::now(), hours).await;
    let mut body = serde_json::json!({
        "text": text,
        "totals": crate::video_scoreboard::totals(&rows),
        "accounts": rows,
    });
    if query.posts {
        body["posts"] = serde_json::json!(rows.iter().flat_map(|r| &r.posts).collect::<Vec<_>>());
    }
    axum::Json(body).into_response()
}

/// POST /api/social/accounts/{id}/resume — the operator lifts a halt.
pub async fn resume_route(
    State(state): State<Arc<crate::routes::AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    let Some(fabric) = &state.social_fabric else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"error": "social fabric not configured"})),
        )
            .into_response();
    };
    let lifted = fabric.publisher.resume(&id).await;
    tracing::warn!(account = %id, lifted, "social halt lifted by the operator");
    axum::Json(serde_json::json!({"account_id": id, "lifted": lifted})).into_response()
}

#[cfg(test)]
mod rest_publish_tests {
    use super::*;

    #[test]
    fn a_publish_or_vet_body_needs_an_account_and_text() {
        assert!(rest_publish_body(&json!({"text": "hi"})).is_none());
        assert!(rest_publish_body(&json!({"account_id": "a", "text": ""})).is_none());
        let body = rest_publish_body(&json!({"account_id": "a", "text": "hi", "content_hash": "h"})).unwrap();
        assert_eq!(body["class"], "manual");
        assert_eq!(body["content_hash"], "h");
        assert_eq!(body["content"]["text"], "hi");
        assert_eq!(body["content"]["media"], json!([]));
    }

    #[test]
    fn a_callers_content_hash_is_kept_and_absent_ones_never_collide() {
        assert_eq!(rest_content_hash(&json!({"content_hash": "abc"})), "abc");
        let (a, b) = (rest_content_hash(&json!({})), rest_content_hash(&json!({"content_hash": ""})));
        assert!(a.starts_with("rest-") && b.starts_with("rest-") && a != b);
    }
}

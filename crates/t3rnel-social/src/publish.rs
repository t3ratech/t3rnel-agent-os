// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! The publish orchestrator — the only path from "post this" to a provider.
//!
//! Ported semantics from the parked t3rnel-social `publisher.rs`, re-shaped
//! for the fabric: no OAuth manager (credentials arrive resolved), no rusqlite
//! (the [`crate::queue::DestinationStore`] seam instead), budget ledger
//! consulted before every call, route failover across providers.
//!
//! Ordering invariant (§22): everything before the platform call is freely
//! retryable; once `publish` returns `Accepted`, the platform may hold the
//! post and failure handling changes — pending resolution errors mark the
//! destination `Unconfirmed`, never retried.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tracing::warn;

use crate::budget::{Ledger, Refusal};
use crate::gate::{content_type_for, EgressGate, EgressVerdict};
use crate::error::{SocialError, SocialResult};
use crate::provider::{Credential, PendingProgress, PostContent, PostResult, PublishOutcome};
use crate::queue::Queue;
use crate::registry::Registry;
use crate::types::{
    ActKind, Attempt, AttemptOutcome, DestinationRecord, DestinationState, PostClass, ReadKind,
    SocialAccount,
};

/// How many progress checks before giving up on pending work.
const MAX_PENDING_CHECKS: usize = 30;
/// Poll interval between progress checks.
const PENDING_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// What the caller needs to publish: the account, the class, the content.
/// `content_hash` ties this to the strategy's content record.
pub struct PublishRequest {
    pub account: SocialAccount,
    pub content_hash: String,
    pub content: PostContent,
    pub class: PostClass,
    pub scheduled_for: Option<chrono::DateTime<chrono::Utc>>,
}

/// Called with the account id and the halt whenever an account is newly halted.
pub type HaltHook = Arc<dyn Fn(&str, &crate::halt::Halt) + Send + Sync>;

/// Orchestrates one publish end-to-end: enqueue → gate → route → deliver →
/// resolve pending → record. Constructed once per kernel.
pub struct Publisher {
    queue: Arc<Queue>,
    registry: Arc<Registry>,
    ledger: Arc<tokio::sync::RwLock<Ledger>>,
    /// credential_ref → resolver. The kernel binds this to its secret store;
    /// tests bind a map.
    credentials: Arc<dyn CredentialResolver>,
    routes: Vec<crate::types::SocialRoute>,
    /// Content checkpoint asked at send time (the sentinel). Required: a
    /// publisher with no gate would publish unchecked text.
    gate: Arc<dyn EgressGate>,
    /// Told when an account is halted (to alert the operator). Optional.
    halt_hook: Option<HaltHook>,
}

/// Resolves `credential_ref` (+ optional per-account fields) into a
/// [`Credential`]. Implemented by the kernel over its secret store.
#[async_trait::async_trait]
pub trait CredentialResolver: Send + Sync {
    /// `provider_id` is the provider about to be called: an account routed
    /// through several providers resolves a different secret per provider
    /// (`account.credential_refs`), falling back to `credential_ref`.
    async fn resolve(&self, account: &SocialAccount, provider_id: &str) -> SocialResult<Credential>;
}

/// Map-backed resolver for tests.
#[derive(Default)]
pub struct MapCredentials {
    secrets: std::collections::HashMap<String, Credential>,
}

impl MapCredentials {
    pub fn new() -> Self {
        Self {
            secrets: std::collections::HashMap::new(),
        }
    }

    pub fn insert(&mut self, credential_ref: &str, credential: Credential) {
        self.secrets
            .insert(credential_ref.to_string(), credential);
    }
}

#[async_trait::async_trait]
impl CredentialResolver for MapCredentials {
    async fn resolve(&self, account: &SocialAccount, _provider_id: &str) -> SocialResult<Credential> {
        self.secrets.get(&account.credential_ref).cloned().ok_or_else(|| {
            SocialError::MissingCredential(
                account.id.clone(),
                account.credential_ref.clone(),
            )
        })
    }
}

impl Publisher {
    pub fn new(
        queue: Arc<Queue>,
        registry: Arc<Registry>,
        ledger: Arc<tokio::sync::RwLock<Ledger>>,
        credentials: Arc<dyn CredentialResolver>,
        routes: Vec<crate::types::SocialRoute>,
        gate: Arc<dyn EgressGate>,
    ) -> Self {
        Self {
            queue,
            registry,
            ledger,
            credentials,
            routes,
            gate,
            halt_hook: None,
        }
    }

    /// Call `hook(account_id, halt)` whenever an account is newly halted.
    pub fn with_halt_hook(
        mut self,
        hook: HaltHook,
    ) -> Self {
        self.halt_hook = Some(hook);
        self
    }

    /// Refill the ledger from what the queue says went out in the last day. Call once at start.
    pub async fn restore_ledger(&self) -> SocialResult<()> {
        let sent = self.queue.sent_since(chrono::Utc::now() - chrono::Duration::hours(24)).await?;
        let mut ledger = self.ledger.write().await;
        for (at, provider, record) in sent {
            ledger.restore(&record.account_id, &provider, record.class, at);
        }
        Ok(())
    }

    /// Show a failed call to the ledger; halt the account when it signals a block
    /// risk, and tell the hook.
    async fn note_failure(&self, account_id: &str, error: &SocialError, allow_cooling: bool) {
        let halt = self.ledger.write().await.note_error(account_id, error, allow_cooling);
        if let (Some(h), Some(hook)) = (halt, &self.halt_hook) {
            hook(account_id, &h);
        }
    }

    /// Publish through the full contract. Returns the destination record in
    /// its terminal (or in-flight) state.
    ///
    /// The record is enqueued *first* — write-ahead intent — so a crash
    /// between intent and delivery leaves a `Queued` row the reconciler can
    /// pick up rather than a silent loss.
    pub async fn publish(&self, request: PublishRequest) -> SocialResult<DestinationRecord> {
        // Static findings first and before anything is written: a refused post
        // must not leave a record that holds the text we refused to send.
        crate::gate::check_new_post(
            &self.queue,
            &request.account.id,
            &request.content.text,
            request.class,
            &request.content_hash,
        )
        .await?;
        let record = self
            .queue
            .enqueue(
                &request.content_hash,
                &request.account.id,
                &request.account.platform,
                request.class,
                request.scheduled_for,
                serde_json::to_value(&request.content).ok(),
            )
            .await?;

        // Future-scheduled posts wait for the fabric's scheduler tick;
        // delivering now would publish them early.
        if request
            .scheduled_for
            .is_some_and(|t| t > chrono::Utc::now())
        {
            return Ok(record);
        }

        // Shield the record from the scheduler while we deliver inline:
        // a still-Queued row with no future schedule is "due" the moment
        // it exists, so a scheduler tick racing this call would deliver a
        // second copy of the same post.
        self.queue
            .update(&record.id, |r| r.state = DestinationState::InFlight)
            .await?;
        self.deliver(&record.id, &request).await
    }

    /// Judge a post exactly as `publish` will, without writing anything: the
    /// static content checks, then the sentinel with the same content type and
    /// source excerpt. A post that passes here is one `publish` will not refuse
    /// for its content (the sentinel keeps verdicts by content, so asking again
    /// returns the same answer). Used to vet a draft before the operator is
    /// asked to approve it, so an Approve click cannot end in a refusal.
    pub async fn vet(&self, request: &PublishRequest) -> SocialResult<EgressVerdict> {
        match crate::gate::check_new_post(
            &self.queue,
            &request.account.id,
            &request.content.text,
            request.class,
            &request.content_hash,
        )
        .await
        {
            Ok(()) => {}
            Err(SocialError::Refused(why)) => return Ok(EgressVerdict::Refuse(vec![why])),
            Err(e) => return Err(e),
        }
        Ok(self
            .gate
            .check(
                &request.content.text,
                content_type_for(request.class, &request.content.text),
                &request.account.id,
                request
                    .content
                    .settings
                    .get("evidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
            .await)
    }

    /// Deliver an existing queued record (scheduler path and retry path).
    pub async fn deliver(
        &self,
        destination_id: &str,
        request: &PublishRequest,
    ) -> SocialResult<DestinationRecord> {
        // The sentinel is asked at send time, so a scheduled post is judged when
        // it goes out, not when it was queued, and is the last and slowest gate.
        match self
            .gate
            .check(
                &request.content.text,
                content_type_for(request.class, &request.content.text),
                &request.account.id,
                request
                    .content
                    .settings
                    .get("evidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
            .await
        {
            EgressVerdict::Allow => {}
            EgressVerdict::Refuse(findings) => {
                // Judged and refused: terminal, never retried as written.
                return self
                    .queue
                    .record_attempt(
                        destination_id,
                        "sentinel",
                        AttemptOutcome::Failed,
                        None,
                        Some(format!("refused by the sentinel: {}", findings.join("; "))),
                    )
                    .await;
            }
            EgressVerdict::Down(why) => {
                // Not judged: held and retried later, never sent unchecked.
                return self
                    .queue
                    .record_attempt(
                        destination_id,
                        "sentinel",
                        AttemptOutcome::Refused,
                        None,
                        Some(format!("sentinel gate down: {why}")),
                    )
                    .await;
            }
        }

        let candidates = self.registry.candidates(&request.account, &self.routes);
        if candidates.is_empty() {
            // No route at all is terminal, not a spacing refusal — Failed
            // keeps the scheduler from retrying a post that can never go.
            return self
                .queue
                .record_attempt(
                    destination_id,
                    "none",
                    AttemptOutcome::Failed,
                    None,
                    Some(format!(
                        "no provider serves platform {}",
                        request.account.platform
                    )),
                )
                .await;
        }

        // Try providers in route order. A pre-flight refusal (budget, gate)
        // or a transport-level failure before the platform could hold the
        // post moves to the next candidate; once a provider returns
        // `Accepted`, its pending chain owns the outcome.
        let mut last_error = String::new();
        // Whether a provider was called, and whether any call might have posted.
        let (mut called, mut may_have_posted) = (false, false);
        for provider in candidates {
            if !provider.accepts(&request.content) {
                last_error = format!("{} cannot carry this media", provider.identifier());
                self.queue
                    .record_attempt(
                        destination_id,
                        provider.identifier(),
                        AttemptOutcome::Refused,
                        None,
                        Some(last_error.clone()),
                    )
                    .await?;
                continue;
            }
            // Gate: budget ledger decides before any credential work.
            let refusal = {
                let ledger = self.ledger.read().await;
                ledger.check(&request.account, provider.identifier(), request.class)
            };
            if let Err(refusal) = refusal {
                self.queue
                    .record_attempt(
                        destination_id,
                        provider.identifier(),
                        AttemptOutcome::Refused,
                        None,
                        Some(format!("{refusal:?}")),
                    )
                    .await?;
                // The ledger knows when the gap ends: asking every few minutes until then would
                // send the text through the sentinel each time.
                if let Refusal::Spacing { retry_after } = &refusal {
                    self.queue.postpone(destination_id, *retry_after).await?;
                }
                // Budget refusals are account-wide truths — trying the next
                // provider cannot help (spacing/caps are per-account). Only
                // provider-scoped refusals (quota, circuit) fail over.
                if !matches!(
                    refusal,
                    Refusal::ProviderQuota { .. } | Refusal::CircuitOpen { .. }
                ) {
                    return self.queue.get(destination_id).await?.ok_or_else(|| {
                        SocialError::Internal("destination vanished".into())
                    });
                }
                last_error = format!("{refusal:?}");
                continue;
            }

            let credential = match self
                .credentials
                .resolve(&request.account, provider.identifier())
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    // Never skip a provider silently: the attempt is recorded
                    // with its reason, so a failure names which provider was
                    // tried and why it could not be used.
                    last_error = e.to_string();
                    self.queue
                        .record_attempt(
                            destination_id,
                            provider.identifier(),
                            AttemptOutcome::Refused,
                            None,
                            Some(format!("credential: {e}")),
                        )
                        .await?;
                    continue;
                }
            };

            // Media validation before the call.
            for media in &request.content.media {
                if let Err(e) = provider.validate_media(media).await {
                    return self
                        .queue
                        .record_attempt(
                            destination_id,
                            provider.identifier(),
                            AttemptOutcome::Failed,
                            None,
                            Some(format!("media rejected: {e}")),
                        )
                        .await;
                }
            }

            // Spend budget immediately before the call: the limiter exists
            // to keep the account inside quota, and a call already made has
            // consumed it whatever the limiter concludes next.
            {
                let mut ledger = self.ledger.write().await;
                ledger.record(
                    &request.account.id,
                    provider.identifier(),
                    request.class,
                    true,
                );
            }

            match provider.publish(&request.account, &credential, request.content.clone()).await {
                Ok(PublishOutcome::Published(result)) => {
                    let mut ledger = self.ledger.write().await;
                    ledger.record_outcome(provider.identifier(), true);
                    drop(ledger);
                    return self
                        .finish_published(destination_id, provider.identifier(), &result)
                        .await;
                }
                Ok(PublishOutcome::Accepted { pending_data }) => {
                    let mut ledger = self.ledger.write().await;
                    ledger.record_outcome(provider.identifier(), true);
                    drop(ledger);
                    self.queue
                        .record_attempt(
                            destination_id,
                            provider.identifier(),
                            AttemptOutcome::Accepted,
                            Some(pending_data.clone()),
                            None,
                        )
                        .await?;
                    // Resolve pending inline for now; the scheduler's durable
                    // timer path lands with the host-service wiring.
                    return self
                        .resolve_pending(destination_id, provider, &request.account, &credential, pending_data)
                        .await;
                }
                Err(error) => {
                    // A post the platform may already hold must not be
                    // failed or retried — a retry would duplicate it. Recover
                    // the id and leave the destination Unconfirmed: the
                    // scheduler's reconcile sweep re-reads it and upgrades to
                    // Published once the platform verifies it. This is not an
                    // account-health signal, so it never reaches note_failure.
                    if let SocialError::PlatformError(m) = &error {
                        if let Some(post_id) =
                            crate::providers::moltbook::pending_post_id(m)
                        {
                            let pid = post_id.to_string();
                            return self
                                .queue
                                .record_attempt(
                                    destination_id,
                                    provider.identifier(),
                                    AttemptOutcome::Unconfirmed,
                                    Some(serde_json::json!({"post_id": pid})),
                                    Some(format!(
                                        "sent but unconfirmed: {m}. Check the account before reposting."
                                    )),
                                )
                                .await;
                        }
                    }
                    let mut ledger = self.ledger.write().await;
                    ledger.record_outcome(provider.identifier(), false);
                    // A call that certainly posted nothing gives the account's slot back, or the next
                    // provider is refused for spacing and every queued post waits a gap for nothing.
                    called = true;
                    if posted_nothing(&error) {
                        ledger.release(&request.account.id, provider.identifier());
                    } else {
                        may_have_posted = true;
                    }
                    drop(ledger);
                    // A sign of a platform block stops the account here, before
                    // another provider or another post is tried against it.
                    self.note_failure(&request.account.id, &error, true).await;
                    last_error = error.to_string();
                    let outcome = if matches!(error, SocialError::NotSent(_) | SocialError::InvalidMedia(_)) {
                        AttemptOutcome::NotSent
                    } else {
                        AttemptOutcome::Failed
                    };
                    // Credential and rate errors are provider-scoped; anything
                    // else may be content-shaped and fail identically
                    // everywhere, so continue only for clearly
                    // transport-scoped failures.
                    let halted = self.ledger.read().await.halted(&request.account.id).is_some();
                    if halted || !is_failover_worthy(&error) {
                        return self
                            .queue
                            .record_attempt(
                                destination_id,
                                provider.identifier(),
                                outcome,
                                None,
                                Some(last_error.clone()),
                            )
                            .await;
                    }
                    // Failover continues — but the attempt is still recorded so
                    // the destination shows every provider that was tried.
                    self.queue
                        .record_attempt(
                            destination_id,
                            provider.identifier(),
                            outcome,
                            None,
                            Some(last_error.clone()),
                        )
                        .await?;
                }
            }
        }

        // Every provider turned it away without posting: keep it and try later, never lose it.
        if called && !may_have_posted {
            self.queue
                .record_attempt(
                    destination_id,
                    "all",
                    AttemptOutcome::Refused,
                    None,
                    Some(format!("no provider could take it; last: {last_error}")),
                )
                .await?;
            return self.queue.postpone(destination_id, HELD_FOR).await;
        }
        self.queue
            .record_attempt(
                destination_id,
                "all",
                AttemptOutcome::Failed,
                None,
                Some(format!("all providers failed; last: {last_error}")),
            )
            .await
    }

    async fn finish_published(
        &self,
        destination_id: &str,
        provider_id: &str,
        result: &PostResult,
    ) -> SocialResult<DestinationRecord> {
        self.queue
            .update(destination_id, |r| {
                r.state = DestinationState::Published;
                r.provider = Some(provider_id.to_string());
                r.platform_post_id = Some(result.platform_post_id.clone());
                r.platform_url = Some(result.platform_url.clone());
                // A skipped route's note is not an error of a published post.
                r.last_error = None;
                r.attempt_chain.push(Attempt {
                    provider: provider_id.to_string(),
                    started_at: chrono::Utc::now(),
                    outcome: AttemptOutcome::Published,
                    pending_data: None,
                });
            })
            .await
    }

    /// Poll accepted pending work to completion. Errors here mark the
    /// destination `Unconfirmed` — the platform may hold the post, and a
    /// retry would duplicate it.
    async fn resolve_pending(
        &self,
        destination_id: &str,
        provider: Arc<dyn crate::provider::SocialProvider>,
        account: &SocialAccount,
        credential: &Credential,
        initial: Value,
    ) -> SocialResult<DestinationRecord> {
        let mut pending_data = initial;
        for _ in 0..MAX_PENDING_CHECKS {
            match provider.check_progress(account, credential, pending_data.clone()).await {
                Ok(PendingProgress::Pending { pending_data: next }) => {
                    pending_data = next;
                    tokio::time::sleep(PENDING_POLL_INTERVAL).await;
                }
                Ok(PendingProgress::Ready { pending_data: next }) => {
                    match provider.finalize(account, credential, next.clone()).await {
                        Ok(PendingProgress::Completed(result)) => {
                            return self
                                .finish_published(destination_id, provider.identifier(), &result)
                                .await;
                        }
                        Ok(_) => {
                            pending_data = next;
                        }
                        Err(error) => {
                            return self.mark_unconfirmed(destination_id, &error.to_string()).await;
                        }
                    }
                }
                Ok(PendingProgress::Completed(result)) => {
                    return self
                        .finish_published(destination_id, provider.identifier(), &result)
                        .await;
                }
                Err(error) => {
                    return self.mark_unconfirmed(destination_id, &error.to_string()).await;
                }
            }
        }
        self.mark_unconfirmed(
            destination_id,
            &format!("platform did not finish within {MAX_PENDING_CHECKS} checks"),
        )
        .await
    }

    async fn mark_unconfirmed(
        &self,
        destination_id: &str,
        reason: &str,
    ) -> SocialResult<DestinationRecord> {
        warn!(destination_id, reason, "post outcome unconfirmed");
        self.queue
            .record_attempt(
                destination_id,
                "pending",
                AttemptOutcome::Unconfirmed,
                None,
                Some(format!("sent but unconfirmed: {reason}. Check the account before reposting.")),
            )
            .await
    }

    /// Read through the fabric: resolves account → provider → `read`.
    pub async fn read(
        &self,
        account: &SocialAccount,
        kind: ReadKind,
        query: Value,
    ) -> SocialResult<Value> {
        // Reads fail over across route candidates: the first provider may not
        // implement the kind (or may be out of quota) while a later one does.
        let candidates = self.registry.candidates(account, &self.routes);
        let mut last_err = SocialError::ProviderUnavailable(account.platform.clone());
        for provider in candidates {
            let credential = match self.credentials.resolve(account, provider.identifier()).await {
                Ok(c) => c,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            match provider.read(account, &credential, kind, query.clone()).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    // InvalidConfig means "this provider lacks the kind" — skip
                    // quietly. Real errors get a soft note (backs off, no halt).
                    if !matches!(e, SocialError::InvalidConfig(_)) {
                        self.note_failure(&account.id, &e, false).await;
                    }
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    /// Read through a specific provider — reconcile knows which provider
    /// accepted the pending attempt and must ask that one, not whichever
    /// route candidate happens to sort first.
    pub async fn read_via(
        &self,
        provider_id: &str,
        account: &SocialAccount,
        kind: ReadKind,
        query: Value,
    ) -> SocialResult<Value> {
        let provider = self.registry.get(provider_id)?;
        let credential = self.credentials.resolve(account, provider.identifier()).await?;
        provider.read(account, &credential, kind, query).await
    }

    /// Act through the fabric (reconcile, unschedule, …).
    pub async fn act(
        &self,
        account: &SocialAccount,
        kind: ActKind,
        payload: Value,
    ) -> SocialResult<Value> {
        if kind == ActKind::Publish {
            return Err(SocialError::InvalidConfig(
                "use publish() for ActKind::Publish".into(),
            ));
        }
        let candidates = self.registry.candidates(account, &self.routes);
        let provider = candidates
            .into_iter()
            .next()
            .ok_or_else(|| SocialError::ProviderUnavailable(account.platform.clone()))?;
        // A halted account answers nobody and likes nothing. Reconcile only
        // reads state back, so it still runs.
        if matches!(kind, ActKind::Comment | ActKind::Reply | ActKind::LikeComment | ActKind::LikePost) {
            if let Some(h) = self.ledger.read().await.halted(&account.id) {
                return Err(SocialError::Refused(format!("account halted: {}", h.reason)));
            }
        }
        let credential = self.credentials.resolve(account, provider.identifier()).await?;
        let out = provider.act(account, &credential, kind, payload).await;
        if let Err(e) = &out {
            self.note_failure(&account.id, e, true).await;
        }
        out
    }

    /// Halts in force now.
    pub async fn halts(&self) -> Vec<(String, crate::halt::Halt)> {
        self.ledger.read().await.halts_active()
    }

    /// Lift an account's halt. True when there was one.
    pub async fn resume(&self, account_id: &str) -> bool {
        self.ledger.write().await.resume(account_id)
    }
}

/// Errors worth trying the next provider for: transport-scoped failures
/// where another provider might succeed. Content/auth-shape errors fail
/// identically everywhere.
/// How long a post that no provider would take waits before the next try.
const HELD_FOR: std::time::Duration = std::time::Duration::from_secs(6 * 3_600);

/// The errors that prove nothing reached the platform. A transport or platform error does not.
fn posted_nothing(error: &SocialError) -> bool {
    matches!(
        error,
        SocialError::NotSent(_)
            | SocialError::InvalidMedia(_)
            | SocialError::RateLimited(_)
            | SocialError::TokenExpired
            | SocialError::AuthFailed(_)
            | SocialError::MissingCredential(_, _)
            | SocialError::ProviderUnavailable(_)
    )
}

fn is_failover_worthy(error: &SocialError) -> bool {
    matches!(
        error,
        SocialError::RateLimited(_)
            | SocialError::TokenExpired
            | SocialError::AuthFailed(_)
            | SocialError::MissingCredential(_, _)
            | SocialError::HttpClientError(_)
            | SocialError::ProviderUnavailable(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::BudgetLimits;
    use crate::provider::*;
    use crate::queue::MemoryStore;
    use crate::types::SocialAccount;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StubProvider {
        id: &'static str,
        platforms: &'static [&'static str],
        calls: Arc<AtomicUsize>,
        behavior: StubBehavior,
    }

    #[derive(Clone, Copy)]
    enum StubBehavior {
        PublishOk,
        /// The plan is used up: the call is refused and nothing is posted.
        OutOfQuota,
    }

    #[async_trait::async_trait]
    impl SocialProvider for StubProvider {
        fn identifier(&self) -> &'static str {
            self.id
        }
        fn platforms(&self) -> &'static [&'static str] {
            self.platforms
        }
        async fn publish(&self, _: &SocialAccount, _: &Credential, _: PostContent) -> SocialResult<PublishOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.behavior {
                StubBehavior::OutOfQuota => Err(SocialError::ProviderUnavailable("plan used up".into())),
                StubBehavior::PublishOk => Ok(PublishOutcome::Published(PostResult {
                    platform_post_id: "p1".into(),
                    platform_url: "https://example.com/p/1".into(),
                    metadata: Value::Null,
                })),
            }
        }
        async fn check_progress(&self, _: &SocialAccount, _: &Credential, _: Value) -> SocialResult<PendingProgress> {
            Ok(PendingProgress::Completed(PostResult {
                platform_post_id: "p2".into(),
                platform_url: "https://example.com/p/2".into(),
                metadata: Value::Null,
            }))
        }
    }

    fn account() -> SocialAccount {
        SocialAccount {
            id: "a1".into(),
            platform: "x".into(),
            provider: None,
            label: None,
            credential_ref: "K".into(),
            credential_refs: std::collections::HashMap::new(),
            credential_fields: std::collections::HashMap::new(),
            policy: None,
            disabled: false,
        }
    }

    struct ScriptedGate(std::sync::Mutex<EgressVerdict>);

    #[async_trait::async_trait]
    impl EgressGate for ScriptedGate {
        async fn check(&self, _: &str, _: &str, _: &str, _: &str) -> EgressVerdict {
            self.0.lock().unwrap().clone()
        }
    }

    fn harness() -> (
        Publisher,
        Arc<Registry>,
        Arc<tokio::sync::RwLock<Ledger>>,
        Arc<AtomicUsize>,
    ) {
        let registry = Arc::new(Registry::new());
        let ledger = Arc::new(tokio::sync::RwLock::new(Ledger::new(BudgetLimits::default())));
        let mut creds = MapCredentials::new();
        creds.insert("K", Credential::new("secret"));
        let queue = Arc::new(Queue::new(Arc::new(MemoryStore::new())));
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Publisher::new(
                queue,
                registry.clone(),
                ledger.clone(),
                Arc::new(creds),
                vec![],
                Arc::new(ScriptedGate(std::sync::Mutex::new(EgressVerdict::Allow))),
            ),
            registry,
            ledger,
            calls,
        )
    }

    fn request() -> PublishRequest {
        PublishRequest {
            account: account(),
            content_hash: "h".into(),
            content: PostContent {
                text: "hello".into(),
                media: vec![],
                settings: Value::Null,
            },
            class: PostClass::Manual,
            scheduled_for: None,
        }
    }

    #[tokio::test]
    async fn published_record_carries_platform_ids() {
        let (pub_, registry, ledger, calls) = harness();
        registry.register(Arc::new(StubProvider {
            id: "stub",
            platforms: &["x"],
            calls: calls.clone(),
            behavior: StubBehavior::PublishOk,
        }));
        // register_account on the ledger
        ledger.write().await.register_account(&account(), Default::default());

        let rec = pub_.publish(request()).await.unwrap();
        assert_eq!(rec.state, DestinationState::Published);
        assert_eq!(rec.platform_post_id.as_deref(), Some("p1"));
    }

    struct TextOnly;

    #[async_trait::async_trait]
    impl SocialProvider for TextOnly {
        fn identifier(&self) -> &'static str {
            "textonly"
        }
        fn platforms(&self) -> &'static [&'static str] {
            &["x"]
        }
        fn accepts(&self, content: &PostContent) -> bool {
            content.media.is_empty()
        }
        async fn publish(&self, _: &SocialAccount, _: &Credential, _: PostContent) -> SocialResult<PublishOutcome> {
            panic!("a provider that cannot carry the media must not be called")
        }
    }

    #[tokio::test]
    async fn media_a_provider_cannot_carry_goes_to_the_next_one() {
        let (pub_, registry, ledger, calls) = harness();
        registry.register(Arc::new(TextOnly));
        registry.register(Arc::new(StubProvider {
            id: "stub",
            platforms: &["x"],
            calls: calls.clone(),
            behavior: StubBehavior::PublishOk,
        }));
        let mut account = account();
        account.provider = Some("textonly".into());
        account.credential_refs.insert("stub".into(), "K".into());
        ledger.write().await.register_account(&account, Default::default());
        let mut request = request();
        request.account = account;
        request.content.media = vec![MediaItem {
            source: MediaSource::Path { path: "/tmp/v.mp4".into() },
            mime: Some("video/mp4".into()),
            alt_text: None,
        }];
        let routes = vec![crate::types::SocialRoute {
            platform: "x".into(),
            providers: vec!["textonly".into(), "stub".into()],
        }];
        let pub_ = Publisher { routes, ..pub_ };

        let rec = pub_.publish(request).await.unwrap();
        assert_eq!(rec.state, DestinationState::Published);
        assert_eq!(rec.provider.as_deref(), Some("stub"));
        assert_eq!(rec.last_error, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unregistered_account_refuses_before_provider() {
        let (pub_, registry, _ledger, calls) = harness();
        registry.register(Arc::new(StubProvider {
            id: "stub",
            platforms: &["x"],
            calls: calls.clone(),
            behavior: StubBehavior::PublishOk,
        }));
        let rec = pub_.publish(request()).await.unwrap();
        assert_eq!(rec.state, DestinationState::Queued); // refused → requeued
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_post_inside_the_gap_is_tried_again_when_the_gap_ends_and_not_before() {
        let (pub_, registry, ledger, calls) = harness();
        registry.register(Arc::new(StubProvider {
            id: "stub",
            platforms: &["x"],
            calls: calls.clone(),
            behavior: StubBehavior::PublishOk,
        }));
        let day = std::time::Duration::from_secs(86_400);
        let policy = t3rnel_types::social::AccountPolicy { global_gap: day, ..Default::default() };
        ledger.write().await.register_account(&account(), policy);
        assert_eq!(pub_.publish(request()).await.unwrap().state, DestinationState::Published);
        let second = PublishRequest { content_hash: "h2".into(), ..request() };
        let held = pub_.publish(second).await.unwrap();
        assert_eq!(held.state, DestinationState::Queued);
        let wait = held.scheduled_for.unwrap() - chrono::Utc::now();
        assert!(wait > chrono::Duration::hours(23), "tried again in {wait}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn once_a_day() -> t3rnel_types::social::AccountPolicy {
        t3rnel_types::social::AccountPolicy { global_gap: std::time::Duration::from_secs(86_400), ..Default::default() }
    }

    #[tokio::test]
    async fn a_provider_that_posted_nothing_leaves_the_days_slot_for_the_next_one() {
        let (pub_, registry, ledger, calls) = harness();
        let spent = Arc::new(AtomicUsize::new(0));
        registry.register(Arc::new(StubProvider { id: "full", platforms: &["x"], calls: spent.clone(), behavior: StubBehavior::OutOfQuota }));
        registry.register(Arc::new(StubProvider { id: "stub", platforms: &["x"], calls: calls.clone(), behavior: StubBehavior::PublishOk }));
        let mut account = account();
        account.provider = Some("full".into());
        account.credential_refs.insert("stub".into(), "K".into());
        ledger.write().await.register_account(&account, once_a_day());
        let routes = vec![crate::types::SocialRoute { platform: "x".into(), providers: vec!["full".into(), "stub".into()] }];
        let pub_ = Publisher { routes, ..pub_ };

        let rec = pub_.publish(PublishRequest { account: account.clone(), ..request() }).await.unwrap();
        assert_eq!(rec.state, DestinationState::Published);
        assert_eq!(rec.provider.as_deref(), Some("stub"));
        // The post that did go out holds the slot.
        let second = PublishRequest { account, content_hash: "h2".into(), ..request() };
        assert_eq!(pub_.publish(second).await.unwrap().state, DestinationState::Queued);
        assert_eq!((spent.load(Ordering::SeqCst), calls.load(Ordering::SeqCst)), (1, 1));
    }

    #[tokio::test]
    async fn a_post_no_provider_would_take_is_kept_and_takes_no_slot() {
        let (pub_, registry, ledger, calls) = harness();
        registry.register(Arc::new(StubProvider { id: "stub", platforms: &["x"], calls: calls.clone(), behavior: StubBehavior::OutOfQuota }));
        ledger.write().await.register_account(&account(), once_a_day());

        let held = pub_.publish(request()).await.unwrap();
        assert_eq!(held.state, DestinationState::Queued);
        assert!(held.scheduled_for.unwrap() - chrono::Utc::now() > chrono::Duration::hours(5));
        pub_.publish(PublishRequest { content_hash: "h2".into(), ..request() }).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "the next post is not refused for spacing");
    }

    #[tokio::test]
    async fn a_restart_does_not_forget_what_went_out_today() {
        let (pub_, registry, ledger, calls) = harness();
        registry.register(Arc::new(StubProvider { id: "stub", platforms: &["x"], calls: calls.clone(), behavior: StubBehavior::PublishOk }));
        ledger.write().await.register_account(&account(), once_a_day());
        assert_eq!(pub_.publish(request()).await.unwrap().state, DestinationState::Published);

        let empty = Arc::new(tokio::sync::RwLock::new(Ledger::new(BudgetLimits::default())));
        empty.write().await.register_account(&account(), once_a_day());
        let restarted = Publisher { ledger: empty, ..pub_ };
        restarted.restore_ledger().await.unwrap();

        let second = PublishRequest { content_hash: "h2".into(), ..request() };
        assert_eq!(restarted.publish(second).await.unwrap().state, DestinationState::Queued);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn harness_with_gate(
        verdict: EgressVerdict,
    ) -> (Publisher, Arc<Registry>, Arc<Queue>, Arc<AtomicUsize>) {
        let registry = Arc::new(Registry::new());
        let ledger = Arc::new(tokio::sync::RwLock::new(Ledger::new(BudgetLimits::default())));
        let mut creds = MapCredentials::new();
        creds.insert("K", Credential::new("secret"));
        let queue = Arc::new(Queue::new(Arc::new(MemoryStore::new())));
        let calls = Arc::new(AtomicUsize::new(0));
        let pub_ = Publisher::new(
            queue.clone(),
            registry.clone(),
            ledger.clone(),
            Arc::new(creds),
            vec![],
            Arc::new(ScriptedGate(std::sync::Mutex::new(verdict))),
        );
        registry.register(Arc::new(StubProvider {
            id: "stub",
            platforms: &["x"],
            calls: calls.clone(),
            behavior: StubBehavior::PublishOk,
        }));
        (pub_, registry, queue, calls)
    }

    async fn registered(pub_: &Publisher) {
        pub_.ledger.write().await.register_account(&account(), Default::default());
    }

    #[tokio::test]
    async fn text_with_a_secret_is_refused_before_any_record_exists() {
        let (pub_, _r, queue, calls) = harness_with_gate(EgressVerdict::Allow);
        registered(&pub_).await;
        let mut req = request();
        req.content.text = "debug: Authorization: Bearer abc123 on 127.0.0.1:50051".into();
        let err = pub_.publish(req).await.unwrap_err();
        assert!(matches!(err, SocialError::Refused(ref m) if m.contains("must never be published")), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "provider was called for a refused post");
        let all = queue.recent_for_account("a1", chrono::Utc::now() - chrono::Duration::days(1)).await.unwrap();
        assert!(all.is_empty(), "the refused text was persisted: {all:?}");
    }

    #[tokio::test]
    async fn near_duplicate_of_an_earlier_post_is_refused() {
        let (pub_, _r, _q, calls) = harness_with_gate(EgressVerdict::Allow);
        registered(&pub_).await;
        let mut first = request();
        first.content_hash = "h1".into();
        first.content.text = "Agents that operate files browsers and processes natively with persistent memory and explicit permission gates on every action they take".into();
        pub_.publish(first).await.unwrap();
        let mut again = request();
        again.content_hash = "h2".into();
        again.content.text = "Agents that operate files browsers and processes natively with persistent memory and explicit permission gates on every action you allow".into();
        let err = pub_.publish(again).await.unwrap_err();
        assert!(matches!(err, SocialError::Refused(ref m) if m.contains("already posted")), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn identical_hash_is_refused_even_for_text_too_short_to_shingle() {
        let (pub_, _r, _q, _c) = harness_with_gate(EgressVerdict::Allow);
        registered(&pub_).await;
        pub_.publish(request()).await.unwrap();
        let err = pub_.publish(request()).await.unwrap_err();
        assert!(matches!(err, SocialError::Refused(ref m) if m.contains("identical")), "{err}");
    }

    #[tokio::test]
    async fn sentinel_refusal_is_terminal_and_nothing_is_sent() {
        let (pub_, _r, _q, calls) = harness_with_gate(EgressVerdict::Refuse(vec!["leaks an incident".into()]));
        registered(&pub_).await;
        let rec = pub_.publish(request()).await.unwrap();
        assert_eq!(rec.state, DestinationState::Failed, "a judged refusal must not be retried");
        assert!(rec.last_error.as_deref().unwrap_or("").contains("leaks an incident"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn sentinel_down_holds_the_post_and_sends_nothing() {
        let (pub_, _r, _q, calls) = harness_with_gate(EgressVerdict::Down("unreachable".into()));
        registered(&pub_).await;
        let rec = pub_.publish(request()).await.unwrap();
        assert_ne!(rec.state, DestinationState::Published);
        assert_ne!(rec.state, DestinationState::Failed, "an unjudged post must be retried, not failed");
        assert!(rec.last_error.as_deref().unwrap_or("").contains("sentinel gate down"));
        assert_eq!(calls.load(Ordering::SeqCst), 0, "text went out without the gate's verdict");
    }
    #[tokio::test]
    async fn vet_mirrors_the_sentinel_and_writes_and_sends_nothing() {
        for (verdict, expect_allow) in [
            (EgressVerdict::Allow, true),
            (EgressVerdict::Refuse(vec!["unsupported claim".into()]), false),
            (EgressVerdict::Down("unreachable".into()), false),
        ] {
            let (pub_, _r, q, calls) = harness_with_gate(verdict.clone());
            registered(&pub_).await;
            let got = pub_.vet(&request()).await.unwrap();
            assert_eq!(got == EgressVerdict::Allow, expect_allow, "{got:?}");
            assert_eq!(got, verdict, "vet returns the sentinel's own answer");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "vetting must not publish");
            let since = chrono::Utc::now() - chrono::Duration::days(1);
            assert!(q.recent_for_account("a1", since).await.unwrap().is_empty(), "vetting must not write a record");
        }
    }
}

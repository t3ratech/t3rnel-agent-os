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
}

/// Resolves `credential_ref` (+ optional per-account fields) into a
/// [`Credential`]. Implemented by the kernel over its secret store.
#[async_trait::async_trait]
pub trait CredentialResolver: Send + Sync {
    async fn resolve(&self, account: &SocialAccount) -> SocialResult<Credential>;
}

/// Map-backed resolver for tests.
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
    async fn resolve(&self, account: &SocialAccount) -> SocialResult<Credential> {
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
    ) -> Self {
        Self {
            queue,
            registry,
            ledger,
            credentials,
            routes,
        }
    }

    /// Publish through the full contract. Returns the destination record in
    /// its terminal (or in-flight) state.
    ///
    /// The record is enqueued *first* — write-ahead intent — so a crash
    /// between intent and delivery leaves a `Queued` row the reconciler can
    /// pick up rather than a silent loss.
    pub async fn publish(&self, request: PublishRequest) -> SocialResult<DestinationRecord> {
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

    /// Deliver an existing queued record (scheduler path and retry path).
    pub async fn deliver(
        &self,
        destination_id: &str,
        request: &PublishRequest,
    ) -> SocialResult<DestinationRecord> {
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
        for provider in candidates {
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

            let credential = match self.credentials.resolve(&request.account).await {
                Ok(c) => c,
                Err(e) => {
                    last_error = e.to_string();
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
                    let mut ledger = self.ledger.write().await;
                    ledger.record_outcome(provider.identifier(), false);
                    drop(ledger);
                    last_error = error.to_string();
                    // Credential and rate errors are provider-scoped; anything
                    // else may be content-shaped and fail identically
                    // everywhere — but trying the next provider costs one
                    // budget slot already spent, so continue only for
                    // clearly transport-scoped failures.
                    if !is_failover_worthy(&error) {
                        return self
                            .queue
                            .record_attempt(
                                destination_id,
                                provider.identifier(),
                                AttemptOutcome::Failed,
                                None,
                                Some(last_error.clone()),
                            )
                            .await;
                    }
                }
            }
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
        let candidates = self.registry.candidates(account, &self.routes);
        let provider = candidates
            .into_iter()
            .next()
            .ok_or_else(|| SocialError::ProviderUnavailable(account.platform.clone()))?;
        let credential = self.credentials.resolve(account).await?;
        provider.read(account, &credential, kind, query).await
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
        let credential = self.credentials.resolve(account).await?;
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
        let credential = self.credentials.resolve(account).await?;
        provider.act(account, &credential, kind, payload).await
    }
}

/// Errors worth trying the next provider for: transport-scoped failures
/// where another provider might succeed. Content/auth-shape errors fail
/// identically everywhere.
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
            credential_fields: std::collections::HashMap::new(),
            policy: None,
            disabled: false,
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
}

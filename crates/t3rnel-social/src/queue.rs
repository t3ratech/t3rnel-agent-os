// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Destination queue — one record per (content, account) pair.
//!
//! Write-ahead intent: a record is persisted *before* any provider call so a
//! crash mid-publish leaves evidence, not a mystery. `Unconfirmed` records
//! are never auto-retried; [`Queue::reconcile`] asks the provider what the
//! platform actually holds.
//!
//! Storage is a trait so the kernel can back it with its own store; the
//! in-memory implementation serves tests and single-process use.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::RwLock;

use crate::error::{SocialError, SocialResult};
use crate::types::{
    Attempt, AttemptOutcome, DestinationRecord, DestinationState, PostClass,
};

/// Persistence seam. The kernel implements this over its store; tests use
/// [`MemoryStore`].
#[async_trait]
pub trait DestinationStore: Send + Sync {
    async fn put(&self, record: &DestinationRecord) -> SocialResult<()>;
    async fn get(&self, id: &str) -> SocialResult<Option<DestinationRecord>>;
    async fn list_by_state(&self, state: DestinationState) -> SocialResult<Vec<DestinationRecord>>;
    async fn list_due(&self, now: chrono::DateTime<chrono::Utc>) -> SocialResult<Vec<DestinationRecord>>;
    async fn list_by_account(&self, account_id: &str) -> SocialResult<Vec<DestinationRecord>>;
    async fn delete(&self, id: &str) -> SocialResult<()>;
}

/// In-memory store for tests and embedded use.
#[derive(Default)]
pub struct MemoryStore {
    inner: RwLock<HashMap<String, DestinationRecord>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl DestinationStore for MemoryStore {
    async fn put(&self, record: &DestinationRecord) -> SocialResult<()> {
        self.inner
            .write()
            .await
            .insert(record.id.clone(), record.clone());
        Ok(())
    }

    async fn get(&self, id: &str) -> SocialResult<Option<DestinationRecord>> {
        Ok(self.inner.read().await.get(id).cloned())
    }

    async fn list_by_state(&self, state: DestinationState) -> SocialResult<Vec<DestinationRecord>> {
        Ok(self
            .inner
            .read()
            .await
            .values()
            .filter(|r| r.state == state)
            .cloned()
            .collect())
    }

    async fn list_due(&self, now: chrono::DateTime<chrono::Utc>) -> SocialResult<Vec<DestinationRecord>> {
        Ok(self
            .inner
            .read()
            .await
            .values()
            .filter(|r| {
                matches!(r.state, DestinationState::Queued | DestinationState::Waiting)
                    && r.scheduled_for.is_none_or(|t| t <= now)
            })
            .cloned()
            .collect())
    }

    async fn list_by_account(&self, account_id: &str) -> SocialResult<Vec<DestinationRecord>> {
        Ok(self
            .inner
            .read()
            .await
            .values()
            .filter(|r| r.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete(&self, id: &str) -> SocialResult<()> {
        self.inner.write().await.remove(id);
        Ok(())
    }
}

/// The queue facade callers use. Holds the store; scheduling decisions
/// (when a record becomes due) belong to the caller/strategy — the queue
/// owns state transitions and attempt chains.
pub struct Queue {
    store: Arc<dyn DestinationStore>,
}

impl Queue {
    pub fn new(store: Arc<dyn DestinationStore>) -> Self {
        Self { store }
    }

    /// Write-ahead intent: persist a Queued record before any call.
    pub async fn enqueue(
        &self,
        content_hash: &str,
        account_id: &str,
        platform: &str,
        class: PostClass,
        scheduled_for: Option<chrono::DateTime<chrono::Utc>>,
        content_json: Option<serde_json::Value>,
    ) -> SocialResult<DestinationRecord> {
        let now = Utc::now();
        let record = DestinationRecord {
            id: uuid::Uuid::new_v4().to_string(),
            content_hash: content_hash.to_string(),
            account_id: account_id.to_string(),
            platform: platform.to_string(),
            provider: None,
            class,
            state: DestinationState::Queued,
            scheduled_for,
            attempt_chain: Vec::new(),
            platform_post_id: None,
            platform_url: None,
            last_error: None,
            content_json,
            created_at: now,
            updated_at: now,
        };
        self.store.put(&record).await?;
        Ok(record)
    }

    pub async fn get(&self, id: &str) -> SocialResult<Option<DestinationRecord>> {
        self.store.get(id).await
    }

    /// Due records in the order they go out: posts a person asked for, then promotion, then
    /// organic material, and the oldest first within each. An account may have one slot a day, so
    /// the order decides what is published at all.
    pub async fn due(&self) -> SocialResult<Vec<DestinationRecord>> {
        let mut records = self.store.list_due(Utc::now()).await?;
        records.sort_by_key(|r| {
            let rank = match r.class {
                PostClass::Manual | PostClass::Reply => 0,
                PostClass::Promo => 1,
                PostClass::OrganicMaterial => 2,
            };
            (rank, r.created_at)
        });
        Ok(records)
    }

    /// Posts of this account that are accepted but not out yet.
    pub async fn waiting_for_account(&self, account_id: &str) -> SocialResult<u32> {
        let records = self.store.list_by_account(account_id).await?;
        Ok(records
            .iter()
            .filter(|r| matches!(r.state, DestinationState::Queued | DestinationState::Waiting))
            .count() as u32)
    }

    /// Leave a refused record alone until the refusal can have ended.
    pub async fn postpone(&self, id: &str, wait: std::time::Duration) -> SocialResult<DestinationRecord> {
        let wait = chrono::Duration::from_std(wait).map_err(|e| SocialError::Internal(e.to_string()))?;
        self.update(id, |r| r.scheduled_for = Some(Utc::now() + wait)).await
    }

    /// Every record for one account created at or after `since` — the history
    /// the duplicate check compares new text against. Failed and refused posts
    /// are included: wording we already tried to send counts as sent.
    pub async fn recent_for_account(
        &self,
        account_id: &str,
        since: chrono::DateTime<Utc>,
    ) -> SocialResult<Vec<DestinationRecord>> {
        let mut records = self.store.list_by_account(account_id).await?;
        records.retain(|r| r.created_at >= since);
        Ok(records)
    }

    /// Every post that went, or may have gone, to a platform since `since`, oldest first, with when
    /// and through which provider.
    pub async fn sent_since(
        &self,
        since: chrono::DateTime<Utc>,
    ) -> SocialResult<Vec<(chrono::DateTime<Utc>, String, DestinationRecord)>> {
        let mut sent = Vec::new();
        for state in [DestinationState::Published, DestinationState::Unconfirmed, DestinationState::InFlight] {
            for record in self.store.list_by_state(state).await? {
                let last = record.attempt_chain.iter().rev().find(|a| {
                    matches!(a.outcome, AttemptOutcome::Published | AttemptOutcome::Accepted | AttemptOutcome::Unconfirmed)
                });
                if let Some((at, provider)) = last.map(|a| (a.started_at, a.provider.clone())) {
                    if at >= since {
                        sent.push((at, provider, record));
                    }
                }
            }
        }
        sent.sort_by_key(|(at, ..)| *at);
        Ok(sent)
    }

    pub async fn unconfirmed(&self) -> SocialResult<Vec<DestinationRecord>> {
        self.store.list_by_state(DestinationState::Unconfirmed).await
    }

    /// Transition helper: mutate and persist atomically enough for our
    /// purposes (single-writer kernel).
    pub async fn update<F>(&self, id: &str, f: F) -> SocialResult<DestinationRecord>
    where
        F: FnOnce(&mut DestinationRecord),
    {
        let mut record = self
            .store
            .get(id)
            .await?
            .ok_or_else(|| SocialError::NotFound(format!("no destination {id}")))?;
        f(&mut record);
        record.updated_at = Utc::now();
        self.store.put(&record).await?;
        Ok(record)
    }

    /// Append an attempt outcome and move the state machine.
    pub async fn record_attempt(
        &self,
        id: &str,
        provider: &str,
        outcome: AttemptOutcome,
        pending_data: Option<serde_json::Value>,
        error: Option<String>,
    ) -> SocialResult<DestinationRecord> {
        self.update(id, |r| {
            r.attempt_chain.push(Attempt {
                provider: provider.to_string(),
                started_at: Utc::now(),
                outcome,
                pending_data,
            });
            r.last_error = error;
            match outcome {
                AttemptOutcome::Published => r.state = DestinationState::Published,
                AttemptOutcome::Unconfirmed => r.state = DestinationState::Unconfirmed,
                AttemptOutcome::Refused | AttemptOutcome::Failed | AttemptOutcome::NotSent => {
                    // Failed stays retryable by the scheduler's decision;
                    // refused goes back to Queued so a later slot can retry
                    // once spacing/quota clears. A refused row with no
                    // future schedule would be "due" on the very next tick
                    // and retry every 60s forever, so push its schedule
                    // out instead — the ledger re-check is cheap but the
                    // attempt chain is not.
                    if outcome == AttemptOutcome::Refused {
                        r.state = DestinationState::Queued;
                        let retry_at = Utc::now() + chrono::Duration::minutes(5);
                        if r.scheduled_for.is_none_or(|t| t <= retry_at) {
                            r.scheduled_for = Some(retry_at);
                        }
                    } else {
                        r.state = DestinationState::Failed;
                    }
                }
                AttemptOutcome::Accepted => r.state = DestinationState::InFlight,
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enqueue_persists_queued_record() {
        let q = Queue::new(Arc::new(MemoryStore::new()));
        let r = q
            .enqueue("hash1", "acct", "x", PostClass::Promo, None, None)
            .await
            .unwrap();
        assert_eq!(r.state, DestinationState::Queued);
        assert!(q.get(&r.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn scheduled_record_not_due_until_time() {
        let q = Queue::new(Arc::new(MemoryStore::new()));
        let future = Utc::now() + chrono::Duration::hours(1);
        q.enqueue("h", "a", "x", PostClass::Manual, Some(future), None)
            .await
            .unwrap();
        assert!(q.due().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn due_posts_come_out_in_a_known_order() {
        let q = Queue::new(Arc::new(MemoryStore::new()));
        for (hash, class) in [
            ("organic-old", PostClass::OrganicMaterial),
            ("promo-old", PostClass::Promo),
            ("organic-new", PostClass::OrganicMaterial),
            ("manual", PostClass::Manual),
            ("promo-new", PostClass::Promo),
        ] {
            q.enqueue(hash, "a", "x", class, None, None).await.unwrap();
        }
        let order: Vec<String> = q.due().await.unwrap().into_iter().map(|r| r.content_hash).collect();
        assert_eq!(order, ["manual", "promo-old", "promo-new", "organic-old", "organic-new"]);
    }

    #[tokio::test]
    async fn waiting_counts_only_this_accounts_unsent_posts() {
        let q = Queue::new(Arc::new(MemoryStore::new()));
        let later = Some(Utc::now() + chrono::Duration::hours(1));
        q.enqueue("1", "a", "x", PostClass::Promo, later, None).await.unwrap();
        q.enqueue("2", "b", "x", PostClass::Promo, None, None).await.unwrap();
        let sent = q.enqueue("3", "a", "x", PostClass::Promo, None, None).await.unwrap();
        q.record_attempt(&sent.id, "p", AttemptOutcome::Published, None, None).await.unwrap();
        assert_eq!(q.waiting_for_account("a").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn refused_attempt_returns_to_queue_unconfirmed_never_retries() {
        let q = Queue::new(Arc::new(MemoryStore::new()));
        let r = q.enqueue("h", "a", "x", PostClass::Manual, None, None).await.unwrap();

        q.record_attempt(&r.id, "zernio", AttemptOutcome::Refused, None, Some("spacing".into()))
            .await
            .unwrap();
        let rec = q.get(&r.id).await.unwrap().unwrap();
        assert_eq!(rec.state, DestinationState::Queued);

        q.record_attempt(&r.id, "zernio", AttemptOutcome::Unconfirmed, None, Some("timeout".into()))
            .await
            .unwrap();
        let rec = q.get(&r.id).await.unwrap().unwrap();
        assert_eq!(rec.state, DestinationState::Unconfirmed);
        assert_eq!(q.unconfirmed().await.unwrap().len(), 1);
    }
}

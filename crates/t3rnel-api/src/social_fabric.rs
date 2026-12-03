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
use t3rnel_runtime::plugin_grpc::SocialPort;
use t3rnel_social::budget::Ledger;
use t3rnel_social::error::{SocialError, SocialResult};
use t3rnel_social::file_store::FileStore;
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
}

/// `credential_ref` names an environment variable holding the secret.
/// Per-account non-secret fields ride on the account config. This is the
/// only resolver the kernel ships; a vault-backed resolver can replace it
/// without touching providers.
struct EnvCredentials;

#[async_trait]
impl CredentialResolver for EnvCredentials {
    async fn resolve(&self, account: &SocialAccount) -> SocialResult<Credential> {
        let secret = std::env::var(&account.credential_ref).map_err(|_| {
            SocialError::MissingCredential(account.id.clone(), account.credential_ref.clone())
        })?;
        let mut credential = Credential::new(secret);
        for (key, value) in &account.credential_fields {
            credential = credential.with_field(key.clone(), value.clone());
        }
        Ok(credential)
    }
}

/// Build the fabric. Returns `None` when `[social]` declares no accounts —
/// the service then reports UNAVAILABLE rather than pretending to publish.
pub fn build(config: &SocialConfig, state_dir: &Path) -> SocialResult<Option<Arc<SocialFabric>>> {
    if config.accounts.is_empty() {
        return Ok(None);
    }

    let registry = Arc::new(Registry::new());
    registry.register(Arc::new(t3rnel_social::providers::zernio::ZernioProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::buffer::BufferProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::moltbook::MoltbookProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::typefully::TypefullyProvider::new()));
    registry.register(Arc::new(t3rnel_social::providers::upload_post::UploadPostProvider::new()));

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
    let ledger = Arc::new(tokio::sync::RwLock::new(ledger));

    let publisher = Publisher::new(
        queue.clone(),
        registry,
        ledger.clone(),
        Arc::new(EnvCredentials),
        config.routes.clone(),
    );

    let fabric = Arc::new(SocialFabric {
        publisher,
        queue,
        ledger,
        accounts,
        _store: store,
    });

    // Durable scheduler: records carry their content (content_json) and
    // fire time, so scheduled posts survive restarts. Immediate publishes
    // are delivered inline by publish(); this loop also retries records
    // the gate refused back to Queued once their spacing window reopens.
    {
        let fabric = fabric.clone();
        tokio::spawn(async move { fabric.scheduler_loop().await });
    }

    Ok(Some(fabric))
}

impl SocialFabric {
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
    async fn scheduler_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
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
            if let Ok(unconfirmed) = self.queue.unconfirmed().await {
                for record in unconfirmed {
                    self.reconcile_one(&record).await;
                }
            }

            for record in records {
                let Some(content_json) = record.content_json.clone() else {
                    continue;
                };
                let Some(account) = self.accounts.get(&record.account_id).cloned() else {
                    continue;
                };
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
                if let Err(e) = self.publisher.deliver(&record.id, &request).await {
                    tracing::warn!(destination = %record.id, error = %e, "scheduled social publish failed");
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
        let Some(post_id) = record.platform_post_id.clone() else {
            return;
        };
        let payload = serde_json::json!({
            "post_id": post_id,
            "destination_id": record.id,
        });
        let result = match self.publisher.act(&account, ActKind::Reconcile, payload).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(destination = %record.id, error = %e, "social reconcile skipped");
                return;
            }
        };
        let found = result.get("found").and_then(|v| v.as_bool()).unwrap_or(false);
        let live = result.get("live").and_then(|v| v.as_bool()).unwrap_or(false);
        if found && live {
            let id = record.id.clone();
            let url = result
                .get("url")
                .or_else(|| result.get("platform_url"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Err(e) = self
                .queue
                .update(&id, |r| {
                    r.state = DestinationState::Published;
                    if let Some(u) = url {
                        r.platform_url = Some(u);
                    }
                })
                .await
            {
                tracing::warn!(destination = %id, error = %e, "social reconcile: failed to mark published");
            } else {
                tracing::info!(destination = %id, "unconfirmed destination confirmed published");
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
        let scheduled_for = req
            .get("scheduled_for")
            .and_then(|v| v.as_str())
            .map(|s| {
                chrono::DateTime::parse_from_rfc3339(s)
                    .map(|t| t.with_timezone(&chrono::Utc))
                    .map_err(|e| format!("bad scheduled_for: {e}"))
            })
            .transpose()?;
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
        let query = req.get("query").cloned().unwrap_or(Value::Null);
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
        let kind: ActKind = serde_json::from_value(
            req.get("kind").cloned().unwrap_or(Value::Null),
        )
        .map_err(|e| format!("bad act kind: {e}"))?;
        let payload = req.get("payload").cloned().unwrap_or(Value::Null);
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
        Ok(json!({
            "account_daily_remaining": view.account_daily_remaining,
            "class_daily_remaining": view.class_daily_remaining,
            "paused": view.paused,
        })
        .to_string())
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
                credential_fields: HashMap::new(),
                policy: None,
                disabled: false,
            }],
            routes: vec![],
            limits: Some(BudgetLimits::default()),
            paused: false,
        }
    }

    #[tokio::test]
    async fn fabric_builds_and_reports_missing_credential() {
        let dir = std::env::temp_dir().join(format!("social-fabric-{}", uuid::Uuid::new_v4()));
        let fabric = build(&config(), &dir).unwrap().expect("fabric");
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
        let fabric = build(&config(), &dir).unwrap().expect("fabric");
        let err = SocialPort::budget(
            fabric.as_ref(),
            &json!({"account_id": "nope", "class": "promo"}).to_string(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("unknown social account"), "{err}");
    }

    #[tokio::test]
    async fn no_accounts_means_no_fabric() {
        let dir = std::env::temp_dir().join(format!("social-fabric-{}", uuid::Uuid::new_v4()));
        assert!(build(&SocialConfig::default(), &dir).unwrap().is_none());
    }
}

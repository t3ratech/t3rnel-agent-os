// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! The provider contract every transport implements.
//!
//! Three-phase publish (ARCHITECTURE §22.2): `publish` → `check_status` →
//! `finalize`. A provider that cannot confirm synchronously returns
//! [`PublishOutcome::Accepted`] and the caller polls [`check_post_progress`]
//! — one read-only check per call, never a sleep inside the provider — until
//! it reports [`PendingProgress::Ready`], then [`finalize_post`] runs the
//! remaining mutations.
//!
//! Credentials arrive already resolved: the fabric's credential seam hands
//! providers a [`Credential`] the host built from the account's
//! `credential_ref`. Providers never read env vars or the vault themselves.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{SocialError, SocialResult};
use crate::types::{ActKind, ReadKind, SocialAccount};

/// A resolved credential for one account on one provider.
///
/// `secret` is zeroized on drop. Providers must not log it.
#[derive(Clone)]
pub struct Credential {
    /// Generic secret material: API key, bot token, app password — whatever
    /// the provider's transport needs. Zernio/Buffer take a single key;
    /// Moltbook takes `key` + optional `handle`.
    pub secret: zeroize::Zeroizing<String>,
    /// Secondary material some transports need (e.g. Moltbook handle,
    /// Buffer organisation id). Kept as opaque pairs.
    pub fields: Vec<(String, String)>,
}

impl Credential {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: zeroize::Zeroizing::new(secret.into()),
            fields: Vec::new(),
        }
    }

    pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((key.into(), value.into()));
        self
    }

    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Content handed to a provider. The fabric has already applied gates,
/// budgets and spacing; the provider's job is transport fidelity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostContent {
    pub text: String,
    #[serde(default)]
    pub media: Vec<MediaItem>,
    /// Platform-specific settings blob (visibility, scheduled time, etc.).
    /// Providers ignore keys they do not understand.
    #[serde(default)]
    pub settings: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaItem {
    /// `url` (public https, net_guard-checked) or `bytes` (base64) or `path`.
    pub source: MediaSource,
    #[serde(default)]
    pub mime: Option<String>,
    #[serde(default)]
    pub alt_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediaSource {
    /// Public https URL; net_guard-checked before use.
    Url { url: String },
    /// Base64-encoded bytes; used when the media never leaves the host.
    Bytes { data: String },
    /// Host-local path; the provider reads it (net_guard does not apply —
    /// the path came from trusted config, not a URL).
    Path { path: String },
}

/// What a publish produced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostResult {
    pub platform_post_id: String,
    pub platform_url: String,
    /// Provider-side metadata worth keeping (e.g. Zernio post id).
    #[serde(default)]
    pub metadata: Value,
}

/// Status of a post as the platform reports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PostStatus {
    Published(PostResult),
    Processing { pending_data: Value },
    Failed { reason: String },
    NotFound,
}

/// Outcome of `publish_post_pending`.
#[derive(Debug)]
pub enum PublishOutcome {
    /// The platform confirmed synchronously.
    Published(PostResult),
    /// The platform accepted work it has not finished; `pending_data` is the
    /// opaque handle the caller threads through `check_post_progress`.
    Accepted { pending_data: Value },
}

/// One read-only progress check.
#[derive(Debug)]
pub enum PendingProgress {
    /// Still working; carry `pending_data` forward and check again later.
    Pending { pending_data: Value },
    /// Ready to finalize; `pending_data` may have been enriched.
    Ready { pending_data: Value },
    /// Done.
    Completed(PostResult),
}

/// A transport. Object-safe; the registry holds `Arc<dyn SocialProvider>`.
#[async_trait]
pub trait SocialProvider: Send + Sync {
    /// Provider id as registered, e.g. `zernio`, `buffer`, `moltbook`.
    fn identifier(&self) -> &'static str;

    /// Platforms this provider can serve (a provider may serve several,
    /// e.g. Zernio serves x/linkedin/instagram/…).
    fn platforms(&self) -> &'static [&'static str];

    /// Concurrent in-flight publishes this provider tolerates.
    fn max_concurrent_posts(&self) -> usize {
        1
    }

    /// Which of the account's credentials this provider consumes.
    /// `primary` is `credential.secret`; named fields come from
    /// `credential.fields`.
    fn credential_fields(&self) -> &'static [&'static str] {
        &[]
    }

    /// Publish content. May return `Accepted` for platforms that process
    /// asynchronously (Buffer queues, Zernio schedules). `account` carries
    /// the platform and any per-account hints (label, pinned provider).
    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome>;

    /// One read-only progress check on accepted work. Never sleeps.
    /// Default refuses loudly rather than inventing progress.
    async fn check_progress(
        &self,
        _account: &SocialAccount,
        _credential: &Credential,
        _pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        Err(SocialError::InvalidConfig(format!(
            "{} accepted a post as pending but does not implement progress checks",
            self.identifier()
        )))
    }

    /// Run remaining mutations once progress reports `Ready`.
    async fn finalize(
        &self,
        _account: &SocialAccount,
        _credential: &Credential,
        _pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        Err(SocialError::InvalidConfig(format!(
            "{} has pending work to finalize but does not implement finalization",
            self.identifier()
        )))
    }

    /// Read platform state. `kind` selects the vocabulary; the query carries
    /// kind-specific parameters.
    async fn read(
        &self,
        _account: &SocialAccount,
        _credential: &Credential,
        _kind: ReadKind,
        _query: Value,
    ) -> SocialResult<Value> {
        Err(SocialError::InvalidConfig(format!(
            "{} does not implement reads",
            self.identifier()
        )))
    }

    /// Non-publish actions (reconcile, delete, unschedule). `kind` is the
    /// closed [`ActKind`] vocabulary minus `Publish`.
    async fn act(
        &self,
        _account: &SocialAccount,
        _credential: &Credential,
        _kind: ActKind,
        _payload: Value,
    ) -> SocialResult<Value> {
        Err(SocialError::InvalidConfig(format!(
            "{} does not implement action {}",
            self.identifier(),
            serde_json::to_string(&_kind).unwrap_or_default()
        )))
    }

    /// Whether this provider can carry this post's media. A provider that
    /// cannot is passed over, so the next one on the account's route takes it.
    fn accepts(&self, _content: &PostContent) -> bool {
        true
    }

    /// Validate media before upload; reject rather than silently drop.
    async fn validate_media(&self, _media: &MediaItem) -> SocialResult<()> {
        Ok(())
    }

    /// Convert media to a platform-acceptable form.
    async fn convert_media(&self, media: &MediaItem) -> SocialResult<MediaItem> {
        Ok(media.clone())
    }

    /// Map a platform error body/status onto a typed error when the provider
    /// recognises it; `None` leaves generic handling.
    fn classify_error(&self, _status: u16, _body: &str) -> Option<SocialError> {
        None
    }
}

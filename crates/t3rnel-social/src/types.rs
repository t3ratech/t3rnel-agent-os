// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Core vocabulary for the social fabric.
//!
//! Every caller — the growth strategy, comms, a CLI, a future plugin — speaks
//! this vocabulary. Providers translate it into platform calls.

use serde::{Deserialize, Serialize};

/// A configured publishing account: one identity on one platform.
///
/// Brands are configuration, not env-var names: an install running two brands
/// declares two accounts; the credential names stay generic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialAccount {
    /// Stable account id, e.g. `x_t3ratech`, `linkedin_teratech`, `moltbook_main`.
    pub id: String,
    /// Platform key matching a provider, e.g. `x`, `linkedin`, `moltbook`.
    pub platform: String,
    /// Which provider transport serves this account. Defaults to the
    /// platform's primary provider; failover rewrites this, never the caller.
    pub provider: Option<String>,
    /// Display name / handle for audit and console output.
    #[serde(default)]
    pub label: Option<String>,
    /// Credential reference — a secret key name or vault reference the host
    /// resolves. Never the secret itself.
    pub credential_ref: String,
    /// Editorial class rules registered for this account (spacing, caps).
    /// See `budget::AccountPolicy`.
    #[serde(default)]
    pub policy: Option<crate::budget::AccountPolicy>,
    /// Disabled accounts are refused at the gate, not at the provider.
    #[serde(default)]
    pub disabled: bool,
}

/// A route: platform → ordered providers. The fabric picks the first
/// provider whose quota and circuit state allow it (plan §4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialRoute {
    pub platform: String,
    /// Provider ids in preference order. Empty means "platform default".
    #[serde(default)]
    pub providers: Vec<String>,
}

/// What kind of post this is. Strategy labels intent; the fabric enforces
/// declared per-class rules (spacing, caps) for every caller alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostClass {
    /// Earned/organic material: launches, technical write-ups, community value.
    OrganicMaterial,
    /// Direct promotion: offers, discounts, product pushes.
    Promo,
    /// A reply in a thread; counts against reply caps, not post caps.
    Reply,
    /// Operator-authored or approved one-off.
    Manual,
}

/// Lifecycle of a destination record (plan §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DestinationState {
    /// Intent written, not yet attempted.
    Queued,
    /// A provider call is in flight.
    InFlight,
    /// Platform confirmed the post; id/url recorded.
    Published,
    /// Terminal failure before the platform could hold the post.
    Failed,
    /// Sent but unconfirmed — the platform may hold it. Never auto-retried.
    Unconfirmed,
    /// Waiting on a durable timer (scheduled slot, pending progress poll).
    Waiting,
}

/// One row per destination: the same content to three accounts is three
/// destination records sharing one content hash (plan §5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationRecord {
    pub id: String,
    pub content_hash: String,
    pub account_id: String,
    pub platform: String,
    pub provider: Option<String>,
    pub class: PostClass,
    pub state: DestinationState,
    pub scheduled_for: Option<chrono::DateTime<chrono::Utc>>,
    pub attempt_chain: Vec<Attempt>,
    pub platform_post_id: Option<String>,
    pub platform_url: Option<String>,
    pub last_error: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// One delivery attempt against one provider for a destination.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attempt {
    pub provider: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub outcome: AttemptOutcome,
    /// Provider-side pending handle carried between progress checks.
    pub pending_data: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    /// Provider accepted; awaiting progress/finalize.
    Accepted,
    /// Terminal success.
    Published,
    /// Terminal failure; error recorded.
    Failed,
    /// Outcome unknown; destination is unconfirmed.
    Unconfirmed,
    /// Refused before any platform call (gate, budget, rate limit).
    Refused,
}

/// What a read request asks for. Closed vocabulary — providers implement
/// only the kinds they support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadKind {
    /// Account identity/profile status.
    AccountStatus,
    /// Post status by platform id or pending handle.
    PostStatus,
    /// Scheduled queue contents for the account.
    QueueStatus,
}

/// What an act request does. Closed vocabulary; anything not listed is not
/// a fabric operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActKind {
    /// Publish content (the primary act).
    Publish,
    /// One progress check on accepted pending work.
    CheckProgress,
    /// Finalize after progress reports ready.
    Finalize,
    /// Reconcile unconfirmed destinations against the platform.
    Reconcile,
}

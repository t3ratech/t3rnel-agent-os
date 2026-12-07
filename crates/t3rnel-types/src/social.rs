// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Social fabric configuration vocabulary.
//!
//! Shared between `t3rnel-types` (kernel config) and `t3rnel-social` (the
//! fabric). These are the *config-facing* types — what an operator writes in
//! `config.toml` under `[social]`. Fabric-internal records (destination
//! records, attempts) live in `t3rnel-social` itself.

use std::collections::HashMap;
use std::time::Duration;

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
    /// Display name / handle for audit, account resolution and console output.
    #[serde(default)]
    pub label: Option<String>,
    /// Credential reference — a secret key name or vault reference the host
    /// resolves. Never the secret itself.
    pub credential_ref: String,
    /// Per-provider credential overrides: provider id → secret key name.
    /// A failover route tries several providers against one account; each
    /// needs its own key. Providers absent from this map use
    /// `credential_ref`.
    #[serde(default)]
    pub credential_refs: HashMap<String, String>,
    /// Non-secret fields the provider consumes alongside the secret
    /// (e.g. `account_id`, `channel_id`, `handle`). Config-visible so an
    /// operator can see exactly what a provider will be given.
    #[serde(default)]
    pub credential_fields: HashMap<String, String>,
    /// Editorial class rules registered for this account (spacing, caps).
    #[serde(default)]
    pub policy: Option<AccountPolicy>,
    /// Disabled accounts are refused at the gate, not at the provider.
    #[serde(default)]
    pub disabled: bool,
}

/// A route: platform → ordered providers. The fabric picks the first
/// provider whose quota and circuit state allow it.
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

/// Global fabric limits, applied on top of per-account policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetLimits {
    /// Max publish attempts per provider per rolling hour.
    #[serde(default = "default_provider_hourly")]
    pub provider_hourly: u32,
    /// Max publish attempts per account per rolling 24h, all classes.
    #[serde(default = "default_account_daily")]
    pub account_daily: u32,
    /// Consecutive provider failures before the circuit opens.
    #[serde(default = "default_circuit_threshold")]
    pub circuit_threshold: u32,
    /// How long an open circuit stays open before a half-open probe.
    #[serde(default = "default_circuit_cooldown")]
    pub circuit_cooldown_secs: u64,
}

fn default_provider_hourly() -> u32 {
    60
}
fn default_account_daily() -> u32 {
    25
}
fn default_circuit_threshold() -> u32 {
    5
}
fn default_circuit_cooldown() -> u64 {
    900
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            provider_hourly: default_provider_hourly(),
            account_daily: default_account_daily(),
            circuit_threshold: default_circuit_threshold(),
            circuit_cooldown_secs: default_circuit_cooldown(),
        }
    }
}

/// Spacing/cap rules for one post class on one account.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ClassRule {
    /// Minimum gap between consecutive posts of this class.
    #[serde(default)]
    pub min_gap: Duration,
    /// Max posts of this class in the rolling 24h window.
    #[serde(default)]
    pub daily_cap: Option<u32>,
}

/// The policy the ledger enforces for one account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountPolicy {
    /// Minimum gap between any two posts regardless of class.
    #[serde(default)]
    pub global_gap: Duration,
    /// Per-class rules.
    #[serde(default)]
    pub classes: HashMap<PostClass, ClassRule>,
}

impl AccountPolicy {
    pub fn set_class_spacing(&mut self, class: PostClass, gap: Duration, daily_cap: Option<u32>) {
        self.classes.insert(
            class,
            ClassRule {
                min_gap: gap,
                daily_cap,
            },
        );
    }
}

/// Per-class spacing rules expressed in config (minutes/caps), converted to
/// [`AccountPolicy`] by [`AccountPolicy::from_rules`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassSpacing {
    /// Minimum minutes between two posts of the same class on an account.
    #[serde(default)]
    pub min_gap_minutes: u32,
    /// Maximum posts of this class per rolling 24h.
    #[serde(default)]
    pub daily_cap: Option<u32>,
}

/// Config-facing account rules; the kernel converts to `AccountPolicy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountRules {
    /// Per-class spacing/caps.
    #[serde(default)]
    pub classes: HashMap<PostClass, ClassSpacing>,
    /// Minimum minutes between any two posts regardless of class.
    #[serde(default)]
    pub global_gap_minutes: u32,
}

impl AccountPolicy {
    /// Build ledger policy from config rules plus platform defaults.
    pub fn from_rules(rules: &AccountRules, platform_defaults: Option<&AccountPolicy>) -> Self {
        let mut policy = platform_defaults.cloned().unwrap_or_default();
        for (class, spacing) in &rules.classes {
            policy.set_class_spacing(
                *class,
                Duration::from_secs(u64::from(spacing.min_gap_minutes) * 60),
                spacing.daily_cap,
            );
        }
        if rules.global_gap_minutes > 0 {
            policy.global_gap = Duration::from_secs(u64::from(rules.global_gap_minutes) * 60);
        }
        policy
    }
}

/// `[social]` section of `config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocialConfig {
    /// Publishing accounts. Empty = fabric present but nothing configured.
    #[serde(default)]
    pub accounts: Vec<SocialAccount>,
    /// Platform → ordered provider preference. Empty = provider default.
    #[serde(default)]
    pub routes: Vec<SocialRoute>,
    /// Global fabric limits applied on top of per-account policy.
    #[serde(default)]
    pub limits: Option<BudgetLimits>,
    /// Master kill switch: when true every publish/read/act is refused.
    #[serde(default)]
    pub paused: bool,
    /// Base URL of the sentinel gate every post is checked against at send
    /// time (e.g. `http://127.0.0.1:5055`). Required when accounts exist.
    #[serde(default)]
    pub sentinel_url: String,
    /// Name of the environment variable holding the sentinel's API key.
    /// Required when accounts exist: an unsigned call is judged by the
    /// strictest policy and would refuse valid posts.
    #[serde(default)]
    pub sentinel_key_ref: String,
    /// The periodic all-networks digest (`[social.digest]`).
    #[serde(default)]
    pub digest: SocialDigestConfig,
}

/// `[social.digest]`: one combined report of every social account, sent on a
/// schedule whether or not anything was posted. A digest that stops saying
/// "posts: 393" is how a stalled account is noticed, so it is sent even when
/// nothing happened.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialDigestConfig {
    /// Master switch.
    #[serde(default = "digest_true")]
    pub enabled: bool,
    /// Hours between digests.
    #[serde(default = "digest_period")]
    pub period_hours: u32,
    /// Quiet period `HH:MM` to `HH:MM` in local time (wraps midnight); a digest
    /// that falls inside it is held until it ends. Empty = never quiet.
    #[serde(default)]
    pub quiet_start: String,
    #[serde(default)]
    pub quiet_end: String,
    /// Local offset from UTC in hours, used for the quiet period and labels.
    #[serde(default)]
    pub utc_offset_hours: i32,
    /// Send the plain version (no limits or thresholds) to WhatsApp.
    #[serde(default = "digest_true")]
    pub whatsapp: bool,
    /// Send the full version (limits, thresholds, errors) to Slack.
    #[serde(default = "digest_true")]
    pub slack: bool,
    /// The sentinel's audit file, for the "sentinel blocked" line. Empty = omit.
    #[serde(default)]
    pub sentinel_audit_path: String,
    /// Accounts whose platform stats are not read. A stats read is a request
    /// against the provider's quota; Buffer's free plan allows 1,000 a month
    /// per channel, and a digest every two hours would spend it on numbers
    /// the provider does not report anyway.
    #[serde(default)]
    pub skip_stats_for: Vec<String>,
    /// Provider and platform quotas shown on the Slack digest as
    /// "used / limit, left". Usage is counted from the fabric's own attempt
    /// records (one per request it sent), so it never spends a request.
    #[serde(default = "default_limit_rules")]
    pub limits: Vec<SocialLimitRule>,
}

/// One quota the digest tracks: attempts through `provider` and/or for
/// accounts on `platform` within a rolling window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialLimitRule {
    /// Shown in the digest, e.g. "Buffer".
    pub label: String,
    /// Count only attempts made through this provider. Empty = any.
    #[serde(default)]
    pub provider: String,
    /// Count only accounts on this platform. Empty = any.
    #[serde(default)]
    pub platform: String,
    /// Rolling window in hours (24 = a day, 720 = 30 days).
    pub window_hours: u32,
    pub limit: u32,
    /// One line per account instead of one for the whole rule (Buffer's
    /// allowance is per channel).
    #[serde(default)]
    pub per_account: bool,
}

fn default_limit_rules() -> Vec<SocialLimitRule> {
    vec![
        SocialLimitRule {
            label: "Buffer requests".into(),
            provider: "buffer".into(),
            platform: String::new(),
            window_hours: 720,
            limit: 1000,
            per_account: true,
        },
        SocialLimitRule {
            label: "Upload-Post uploads".into(),
            provider: "upload-post".into(),
            platform: String::new(),
            window_hours: 720,
            limit: 10,
            per_account: false,
        },
    ]
}

fn digest_true() -> bool {
    true
}
fn digest_period() -> u32 {
    2
}

impl Default for SocialDigestConfig {
    fn default() -> Self {
        SocialDigestConfig {
            enabled: true,
            period_hours: 2,
            quiet_start: String::new(),
            quiet_end: String::new(),
            utc_offset_hours: 0,
            whatsapp: true,
            slack: true,
            sentinel_audit_path: String::new(),
            skip_stats_for: Vec::new(),
            limits: default_limit_rules(),
        }
    }
}

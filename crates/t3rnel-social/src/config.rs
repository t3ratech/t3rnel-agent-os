// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Fabric configuration: accounts, routes, budgets.
//!
//! Lives in `KernelConfig.social` (see t3rnel-types). Deserializes from
//! `[[social.accounts]]` TOML tables. Credential *values* never appear here —
//! `credential_ref` names a secret the host resolves.

use serde::{Deserialize, Serialize};

use crate::budget::{AccountPolicy, BudgetLimits};
use crate::types::{PostClass, SocialAccount, SocialRoute};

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
}

/// Per-class spacing rules an account enforces on *any* caller.
/// Declared here so the fabric — not the strategy — owns the invariant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassSpacing {
    /// Minimum minutes between two posts of the same class on an account.
    #[serde(default)]
    pub min_gap_minutes: u32,
    /// Maximum posts of this class per rolling 24h.
    #[serde(default)]
    pub daily_cap: Option<u32>,
}

/// The account policy the budget ledger enforces. Attached to
/// `SocialAccount.policy` or defaulted per platform.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRules {
    /// Per-class spacing/caps.
    #[serde(default)]
    pub classes: std::collections::HashMap<PostClass, ClassSpacing>,
    /// Minimum minutes between any two posts regardless of class.
    #[serde(default)]
    pub global_gap_minutes: u32,
}

impl Default for AccountRules {
    fn default() -> Self {
        Self {
            classes: std::collections::HashMap::new(),
            global_gap_minutes: 0,
        }
    }
}

/// Bridge: `AccountPolicy` (budget.rs) is the ledger-facing shape; this is
/// the config-facing shape. `AccountPolicy::from_rules` converts.
impl AccountPolicy {
    /// Build ledger policy from config rules plus platform defaults.
    pub fn from_rules(rules: &AccountRules, platform_defaults: Option<&AccountPolicy>) -> Self {
        let mut policy = platform_defaults.cloned().unwrap_or_default();
        for (class, spacing) in &rules.classes {
            policy.set_class_spacing(
                *class,
                std::time::Duration::from_secs(u64::from(spacing.min_gap_minutes) * 60),
                spacing.daily_cap,
            );
        }
        if rules.global_gap_minutes > 0 {
            policy.global_gap =
                std::time::Duration::from_secs(u64::from(rules.global_gap_minutes) * 60);
        }
        policy
    }
}

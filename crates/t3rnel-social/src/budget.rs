// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! The budget ledger — the fabric's global memory of "what may we still do".
//!
//! This is the module that makes the fabric the single publisher: it sees
//! every call from every caller, so it — not any strategy — owns the
//! invariants: per-account caps, per-class spacing, provider quotas,
//! circuit breakers and kill switches. A strategy may *plan* around
//! [`Ledger::budget_remaining`]; it cannot bypass [`Ledger::check`].
//!
//! State is in-memory with a serde snapshot for restart durability. The
//! kernel persists snapshots through its storage layer; the ledger itself
//! stays storage-agnostic.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::SocialError;
use crate::types::{PostClass, SocialAccount};

pub use t3rnel_types::social::{AccountPolicy, BudgetLimits, ClassRule};

/// Why the ledger refused a call. Typed so callers can distinguish "wait"
/// from "never" from "kill switch".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Paused globally or per-account; no call may proceed.
    Paused,
    /// Account disabled in config.
    AccountDisabled,
    /// Account policy spacing/cap not yet satisfied.
    Spacing { retry_after: Duration },
    /// Daily cap reached.
    DailyCap { used: u32, cap: u32 },
    /// Provider hourly quota exhausted.
    ProviderQuota { retry_after: Duration },
    /// Circuit breaker open after consecutive failures.
    CircuitOpen { retry_after: Duration },
    /// Account not configured.
    UnknownAccount(String),
    /// The account is halted: a call failed with a sign the platform may block it.
    Halted(String),
}

impl Refusal {
    pub fn into_error(self) -> SocialError {
        match self {
            Refusal::Paused => SocialError::Refused("social fabric is paused".into()),
            Refusal::AccountDisabled => {
                SocialError::Refused("account is disabled".into())
            }
            Refusal::Spacing { retry_after } => SocialError::RateLimited(
                retry_after.as_secs().min(u64::from(u32::MAX)) as u32,
            ),
            Refusal::DailyCap { used, cap } => SocialError::Refused(format!(
                "daily cap reached: {used}/{cap} posts in the last 24h"
            )),
            Refusal::ProviderQuota { retry_after } => SocialError::RateLimited(
                retry_after.as_secs().min(u64::from(u32::MAX)) as u32,
            ),
            Refusal::CircuitOpen { retry_after } => SocialError::Refused(format!(
                "provider circuit open; retry in {}s",
                retry_after.as_secs()
            )),
            Refusal::UnknownAccount(id) => SocialError::NotFound(format!("no account {id}")),
            Refusal::Halted(why) => SocialError::Refused(format!("account halted: {why}")),
        }
    }
}

/// A recorded publish attempt, for cap/spacing accounting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub account_id: String,
    pub provider: String,
    pub class: PostClass,
    /// Whether the platform accepted (counts toward caps) or the call was
    /// refused pre-flight (does not).
    pub counted: bool,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProviderCircuit {
    consecutive_failures: u32,
    opened_at: Option<DateTime<Utc>>,
}

/// The ledger itself. One instance per kernel; shared by every caller.
pub struct Ledger {
    limits: BudgetLimits,
    /// account_id → policy (from config).
    policies: HashMap<String, AccountPolicy>,
    /// Disabled account ids.
    disabled: std::collections::HashSet<String>,
    /// account_id → recent counted entries (24h window).
    account_log: HashMap<String, VecDeque<LedgerEntry>>,
    /// provider → recent counted entries (1h window).
    provider_log: HashMap<String, VecDeque<LedgerEntry>>,
    /// provider → circuit state.
    circuits: HashMap<String, ProviderCircuit>,
    /// Global pause (config `social.paused` mirrored here for the hot path).
    paused: bool,
    /// Accounts stopped because a call showed a sign of a platform block.
    halts: crate::halt::HaltBook,
    /// Test clock override; production uses Utc::now via entry timestamps.
    now: fn() -> DateTime<Utc>,
}

impl Ledger {
    pub fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            policies: HashMap::new(),
            disabled: std::collections::HashSet::new(),
            account_log: HashMap::new(),
            provider_log: HashMap::new(),
            circuits: HashMap::new(),
            paused: false,
            halts: crate::halt::HaltBook::new(),
            now: Utc::now,
        }
    }

    /// Register an account's policy and enabled state. Called at config load
    /// and whenever `social.accounts` changes.
    pub fn register_account(&mut self, account: &SocialAccount, policy: AccountPolicy) {
        if account.disabled {
            self.disabled.insert(account.id.clone());
        } else {
            self.disabled.remove(&account.id);
        }
        self.policies.insert(account.id.clone(), policy);
    }

    pub fn unregister_account(&mut self, account_id: &str) {
        self.policies.remove(account_id);
        self.disabled.remove(account_id);
    }

    /// Keep halts in `path` so they survive a restart. Fails when the file is
    /// unreadable: guessing that nobody is halted could resume a stopped account.
    pub fn load_halts(&mut self, path: &std::path::Path) -> Result<(), String> {
        self.halts = crate::halt::HaltBook::load(path)?;
        Ok(())
    }

    /// Look at a failed call and halt the account if it shows a block risk.
    /// `allow_cooling` is false for reads. Returns the halt when it is news.
    pub fn note_error(
        &mut self,
        account_id: &str,
        error: &SocialError,
        allow_cooling: bool,
    ) -> Option<crate::halt::Halt> {
        let now = (self.now)();
        let halt = crate::halt::classify(error, now, allow_cooling)?;
        self.halts.set(account_id, halt.clone(), now).then_some(halt)
    }

    /// The halt in force for an account now.
    pub fn halted(&self, account_id: &str) -> Option<crate::halt::Halt> {
        self.halts.active(account_id, (self.now)()).cloned()
    }

    /// Every halt in force now.
    pub fn halts_active(&self) -> Vec<(String, crate::halt::Halt)> {
        self.halts.all_active((self.now)())
    }

    /// Lift an account's halt (the operator's decision). True when there was one.
    pub fn resume(&mut self, account_id: &str) -> bool {
        self.halts.clear(account_id)
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// The gate every publish passes through *before* any provider call.
    /// Returns `Ok(())` or the typed refusal.
    pub fn check(&self, account: &SocialAccount, provider: &str, class: PostClass) -> Result<(), Refusal> {
        if self.paused {
            return Err(Refusal::Paused);
        }
        if self.disabled.contains(&account.id) {
            return Err(Refusal::AccountDisabled);
        }
        if let Some(h) = self.halts.active(&account.id, (self.now)()) {
            return Err(Refusal::Halted(h.reason.clone()));
        }
        if !self.policies.contains_key(&account.id) {
            return Err(Refusal::UnknownAccount(account.id.clone()));
        }

        let now = (self.now)();
        let policy = &self.policies[&account.id];

        // Circuit breaker first: a failing provider refuses cheaply.
        if let Some(circuit) = self.circuits.get(provider) {
            if let Some(opened) = circuit.opened_at {
                let cooldown = Duration::from_secs(self.limits.circuit_cooldown_secs);
                let elapsed = now.signed_duration_since(opened).to_std().unwrap_or_default();
                if elapsed < cooldown {
                    return Err(Refusal::CircuitOpen {
                        retry_after: cooldown - elapsed,
                    });
                }
            }
        }

        let account_entries = self.account_log.get(&account.id);
        let provider_entries = self.provider_log.get(provider);

        // Global gap: any post, any class.
        if let Some(last) = account_entries.and_then(|e| e.back().map(|x| x.at)) {
            let gap = policy.global_gap;
            if gap > Duration::ZERO {
                let elapsed = now.signed_duration_since(last).to_std().unwrap_or_default();
                if elapsed < gap {
                    return Err(Refusal::Spacing {
                        retry_after: gap - elapsed,
                    });
                }
            }
        }

        // Per-class gap and daily cap.
        if let Some(rule) = policy.classes.get(&class) {
            if rule.min_gap > Duration::ZERO {
                if let Some(last) = account_entries
                    .and_then(|e| {
                        e.iter()
                            .rev()
                            .find(|x| x.counted && x.class == class)
                            .map(|x| x.at)
                    })
                {
                    let elapsed = now.signed_duration_since(last).to_std().unwrap_or_default();
                    if elapsed < rule.min_gap {
                        return Err(Refusal::Spacing {
                            retry_after: rule.min_gap - elapsed,
                        });
                    }
                }
            }
            if let Some(cap) = rule.daily_cap {
                let used = account_entries
                    .map(|e| {
                        e.iter()
                            .filter(|x| x.counted && x.class == class && within_24h(x.at, now))
                            .count() as u32
                    })
                    .unwrap_or(0);
                if used >= cap {
                    return Err(Refusal::DailyCap { used, cap });
                }
            }
        }

        // Account-wide daily cap.
        let account_used = account_entries
            .map(|e| e.iter().filter(|x| x.counted && within_24h(x.at, now)).count() as u32)
            .unwrap_or(0);
        if account_used >= self.limits.account_daily {
            return Err(Refusal::DailyCap {
                used: account_used,
                cap: self.limits.account_daily,
            });
        }

        // Provider hourly quota.
        let provider_used = provider_entries
            .map(|e| {
                e.iter()
                    .filter(|x| x.counted && within_hours(x.at, now, 1))
                    .count() as u32
            })
            .unwrap_or(0);
        if provider_used >= self.limits.provider_hourly {
            // Conservative retry hint: the oldest entry in the window ageing
            // out. Cheap approximation: one hour minus nothing — callers
            // reschedule; the exact time is available via budget_remaining.
            return Err(Refusal::ProviderQuota {
                retry_after: Duration::from_secs(60),
            });
        }

        Ok(())
    }

    /// Record the outcome of a checked call. `counted` entries consume
    /// budget; refused pre-flight attempts do not.
    pub fn record(&mut self, account_id: &str, provider: &str, class: PostClass, counted: bool) {
        self.push(LedgerEntry {
            account_id: account_id.to_string(),
            provider: provider.to_string(),
            class,
            counted,
            at: (self.now)(),
        });
    }

    /// Put back a post already made, so a restart does not forget today's gaps and caps.
    /// Call oldest first.
    pub fn restore(&mut self, account_id: &str, provider: &str, class: PostClass, at: DateTime<Utc>) {
        self.push(LedgerEntry {
            account_id: account_id.to_string(),
            provider: provider.to_string(),
            class,
            counted: true,
            at,
        });
    }

    fn push(&mut self, entry: LedgerEntry) {
        let (account_id, provider) = (entry.account_id.clone(), entry.provider.clone());
        self.account_log
            .entry(account_id.to_string())
            .or_default()
            .push_back(entry.clone());
        self.provider_log
            .entry(provider.to_string())
            .or_default()
            .push_back(entry);
        self.prune();
    }

    /// Give back the account's slot after a call that posted nothing, so the next provider, or the
    /// next post, can use it. The provider's own quota stays spent: the call was made.
    pub fn release(&mut self, account_id: &str, provider: &str) {
        if let Some(entries) = self.account_log.get_mut(account_id) {
            if let Some(last) = entries.iter().rposition(|e| e.provider == provider) {
                entries.remove(last);
            }
        }
    }

    /// Report a provider failure/success for circuit-breaker accounting.
    /// Call after the platform call resolves — not for pre-flight refusals.
    pub fn record_outcome(&mut self, provider: &str, success: bool) {
        let circuit = self.circuits.entry(provider.to_string()).or_default();
        if success {
            circuit.consecutive_failures = 0;
            circuit.opened_at = None;
        } else {
            circuit.consecutive_failures += 1;
            if circuit.consecutive_failures >= self.limits.circuit_threshold
                && circuit.opened_at.is_none()
            {
                circuit.opened_at = Some((self.now)());
            }
        }
    }

    /// Snapshot of remaining budget for strategy planning. Read-only;
    /// never a permit.
    pub fn budget_remaining(&self, account: &SocialAccount, class: PostClass) -> BudgetView {
        let now = (self.now)();
        let account_entries = self.account_log.get(&account.id);
        let used_24h = account_entries
            .map(|e| e.iter().filter(|x| x.counted && within_24h(x.at, now)).count() as u32)
            .unwrap_or(0);
        let class_used = account_entries
            .map(|e| {
                e.iter()
                    .filter(|x| x.counted && x.class == class && within_24h(x.at, now))
                    .count() as u32
            })
            .unwrap_or(0);
        BudgetView {
            account_daily_remaining: self.limits.account_daily.saturating_sub(used_24h),
            class_daily_remaining: self
                .policies
                .get(&account.id)
                .and_then(|p| p.classes.get(&class))
                .and_then(|r| r.daily_cap)
                .map(|cap| cap.saturating_sub(class_used)),
            paused: self.paused
                || self.disabled.contains(&account.id)
                || self.halts.active(&account.id, now).is_some(),
        }
    }

    fn prune(&mut self) {
        let now = (self.now)();
        let cutoff_24h = now - chrono::Duration::hours(24);
        let cutoff_1h = now - chrono::Duration::hours(1);
        for entries in self.account_log.values_mut() {
            while entries.front().is_some_and(|e| e.at < cutoff_24h) {
                entries.pop_front();
            }
        }
        for entries in self.provider_log.values_mut() {
            while entries.front().is_some_and(|e| e.at < cutoff_1h) {
                entries.pop_front();
            }
        }
    }

}

/// What a strategy may plan around. Never a permit — `check` decides.
#[derive(Debug, Clone)]
pub struct BudgetView {
    pub account_daily_remaining: u32,
    pub class_daily_remaining: Option<u32>,
    pub paused: bool,
}

fn within_24h(at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(at) < chrono::Duration::hours(24)
}

fn within_hours(at: DateTime<Utc>, now: DateTime<Utc>, hours: i64) -> bool {
    now.signed_duration_since(at) < chrono::Duration::hours(hours)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str) -> SocialAccount {
        SocialAccount {
            id: id.into(),
            platform: "x".into(),
            provider: None,
            label: None,
            credential_ref: "TEST_KEY".into(),
            credential_refs: std::collections::HashMap::new(),
            credential_fields: std::collections::HashMap::new(),
            policy: None,
            disabled: false,
        }
    }

    #[test]
    fn unknown_account_is_refused() {
        let ledger = Ledger::new(BudgetLimits::default());
        let refusal = ledger.check(&account("ghost"), "zernio", PostClass::Promo).unwrap_err();
        assert_eq!(refusal, Refusal::UnknownAccount("ghost".into()));
    }

    #[test]
    fn disabled_account_is_refused() {
        let mut ledger = Ledger::new(BudgetLimits::default());
        let mut a = account("x1");
        a.disabled = true;
        ledger.register_account(&a, AccountPolicy::default());
        assert_eq!(
            ledger.check(&a, "zernio", PostClass::Promo).unwrap_err(),
            Refusal::AccountDisabled
        );
    }

    #[test]
    fn a_halted_account_is_refused_and_reads_as_paused_until_resumed() {
        let mut ledger = Ledger::new(BudgetLimits::default());
        let a = account("x1");
        ledger.register_account(&a, AccountPolicy::default());
        assert!(ledger.check(&a, "zernio", PostClass::OrganicMaterial).is_ok());
        let halt = ledger
            .note_error(&a.id, &SocialError::AuthFailed("HTTP 403 account restricted".into()), true)
            .expect("a hard signal halts");
        assert!(halt.reason.contains("restricted"));
        assert!(matches!(
            ledger.check(&a, "zernio", PostClass::OrganicMaterial),
            Err(Refusal::Halted(_))
        ));
        assert!(ledger.budget_remaining(&a, PostClass::OrganicMaterial).paused);
        assert!(ledger.note_error(&a.id, &SocialError::AuthFailed("again".into()), true).is_none());
        assert!(ledger.resume(&a.id));
        assert!(ledger.check(&a, "zernio", PostClass::OrganicMaterial).is_ok());
    }

    #[test]
    fn pause_refuses_everything() {
        let mut ledger = Ledger::new(BudgetLimits::default());
        let a = account("x1");
        ledger.register_account(&a, AccountPolicy::default());
        ledger.set_paused(true);
        assert_eq!(
            ledger.check(&a, "zernio", PostClass::Promo).unwrap_err(),
            Refusal::Paused
        );
    }

    #[test]
    fn class_spacing_is_enforced_across_callers() {
        let mut ledger = Ledger::new(BudgetLimits::default());
        let a = account("x1");
        let mut policy = AccountPolicy::default();
        policy.set_class_spacing(
            PostClass::Promo,
            Duration::from_secs(1800),
            Some(2),
        );
        ledger.register_account(&a, policy);

        // First promo passes and records.
        assert!(ledger.check(&a, "zernio", PostClass::Promo).is_ok());
        ledger.record("x1", "zernio", PostClass::Promo, true);

        // A second caller's promo 5s later is refused — spacing is fabric truth.
        let refusal = ledger.check(&a, "buffer", PostClass::Promo).unwrap_err();
        assert!(matches!(refusal, Refusal::Spacing { .. }), "{refusal:?}");

        // A different class is not blocked by promo spacing.
        assert!(ledger.check(&a, "zernio", PostClass::OrganicMaterial).is_ok());
    }

    #[test]
    fn daily_cap_counts_only_accepted_calls() {
        let mut ledger = Ledger::new(BudgetLimits {
            account_daily: 2,
            ..BudgetLimits::default()
        });
        let a = account("x1");
        ledger.register_account(&a, AccountPolicy::default());

        ledger.record("x1", "zernio", PostClass::Manual, true);
        ledger.record("x1", "zernio", PostClass::Manual, true);
        // A refused attempt must not consume budget.
        ledger.record("x1", "zernio", PostClass::Manual, false);
        assert_eq!(
            ledger.check(&a, "zernio", PostClass::Manual).unwrap_err(),
            Refusal::DailyCap { used: 2, cap: 2 }
        );
    }

    #[test]
    fn circuit_opens_after_threshold_failures() {
        let mut ledger = Ledger::new(BudgetLimits {
            circuit_threshold: 2,
            circuit_cooldown_secs: 600,
            ..BudgetLimits::default()
        });
        let a = account("x1");
        ledger.register_account(&a, AccountPolicy::default());

        ledger.record_outcome("zernio", false);
        ledger.record_outcome("zernio", false);
        assert!(matches!(
            ledger.check(&a, "zernio", PostClass::Manual).unwrap_err(),
            Refusal::CircuitOpen { .. }
        ));
        // A different provider is unaffected.
        assert!(ledger.check(&a, "buffer", PostClass::Manual).is_ok());
        // Success resets.
        ledger.record_outcome("zernio", true);
    }
}

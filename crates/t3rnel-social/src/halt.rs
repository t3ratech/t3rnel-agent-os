// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Account halts — the fabric's stop button for anything that could get an
//! account blocked.
//!
//! A platform that is about to restrict an account says so first: a rejected
//! login, a "suspended" or "spam" message, a payment problem, a flood of rate
//! limits. Retrying into any of those is what turns a warning into a ban. When
//! a call fails with such a signal the account is **halted**: every publish,
//! reply and like for it is refused until the halt is lifted.
//!
//! * A **hard** halt (credentials rejected, suspension or restriction wording,
//!   payment required) stays until the operator lifts it.
//! * A **cooling** halt (rate limited) lifts itself when its time is up.
//!
//! Halts are written to disk on every change, so a restart cannot quietly
//! resume an account that was stopped.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::error::SocialError;

/// The shortest cooling period a rate limit earns, whatever the provider says:
/// retrying a minute later into the same limit is itself a block risk.
pub const MIN_COOLING_SECS: i64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaltKind {
    /// Stays until the operator lifts it.
    Hard,
    /// Lifts itself at `until`.
    Cooling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Halt {
    pub kind: HaltKind,
    /// The exact error that caused it, for the operator.
    pub reason: String,
    pub since: DateTime<Utc>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
}

impl Halt {
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        match self.kind {
            HaltKind::Hard => true,
            HaltKind::Cooling => self.until.is_none_or(|u| now < u),
        }
    }
}

/// Words a platform or aggregator uses when it is restricting an account or
/// refusing its credentials. Matched case-insensitively at a word boundary
/// inside a provider error, with negated readings (`is_spam=false`,
/// `"spam": false`, `not spam`) excluded — those report the *absence* of the
/// signal and must never halt the account.
const HARD_WORDS: &[&str] = &[
    "suspend",
    "restricted",
    "locked",
    "checkpoint",
    "temporarily blocked",
    "account blocked",
    "action blocked",
    "blocked from",
    "spam",
    "payment_required",
    "payment required",
    "reconnect_required",
    "reconnect required",
    "invalid_credentials",
    "revoked",
    "account disabled",
    "account is disabled",
    "http 401",
    "http 403",
    "violat",
];

/// Affirmative spam flags survive the negation rules above: `is_spam=true`
/// and `"spam":true` (whitespace-insensitive) are real signals.
const HARD_FLAGS: &[&str] = &["spam=true", "spam\":true"];

fn word_char(b: u8) -> bool {
    // '_' is NOT a word char here: provider errors embed signals in
    // snake_case compounds ("linkedin_reconnect_required"), so it must act
    // as a boundary. "is_spam=false" stays safe through the negation check,
    // not through the boundary.
    b.is_ascii_alphanumeric()
}

/// `lower` contains `word` as a standalone token that is not negated. A
/// JSON/logical false just after the word (`spam": false`, `spam=false`)
/// or "not"/"no" just before it (`not spam`) means the message reports the
/// *absence* of the signal — substring matching used to halt accounts on
/// exactly those readings. Matches may be stems ("suspend" inside
/// "suspended"); the negation scan runs past the rest of the enclosing
/// word so `is_violation=false` is still recognised as negated.
fn hard_word_hit(lower: &str, word: &str) -> bool {
    let bytes = lower.as_bytes();
    let w = word.as_bytes();
    let mut start = 0;
    while let Some(found) = lower[start..].find(word) {
        let pos = start + found;
        let mut after = pos + w.len();
        while after < bytes.len() && bytes[after].is_ascii_alphanumeric() {
            after += 1;
        }
        let bounded = pos == 0 || !word_char(bytes[pos - 1]);
        if bounded {
            let tail = lower[after..]
                .chars()
                .take(14)
                .collect::<String>()
                .trim_start_matches(|c: char| c == '"' || c == ':' || c == '=' || c.is_whitespace())
                .to_string();
            let negated_after =
                tail.starts_with("false") || tail.starts_with('0') || tail.starts_with("null");
            let head = lower[..pos]
                .chars()
                .rev()
                .take(14)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            let head = head.trim_end_matches(|c: char| {
                c == '"' || c == ':' || c == '=' || c.is_whitespace()
            });
            let negated_before =
                head == "not" || head == "no" || head.ends_with(" not") || head.ends_with(" no");
            if !negated_after && !negated_before {
                return true;
            }
        }
        start = pos + 1;
    }
    false
}

/// Turn a failed call into a halt, or `None` when the failure says nothing
/// about the account (bad media, a missing post, a network blip, a refused
/// draft). `allow_cooling` is false for read-only calls: a rate-limited read
/// must back off, not stop the account from posting.
pub fn classify(error: &SocialError, now: DateTime<Utc>, allow_cooling: bool) -> Option<Halt> {
    let hard = |reason: String| Halt { kind: HaltKind::Hard, reason, since: now, until: None };
    match error {
        // Meta's "Application does not have permission for this action" means
        // the token authenticated and one endpoint lacks a scope — a
        // capability gap, never a rejected credential. Halting the account
        // for it would stop posting and replies over a read the token was
        // never granted.
        SocialError::AuthFailed(m) if m.contains("does not have permission") => None,
        SocialError::AuthFailed(m) => Some(hard(format!("credentials or account rejected: {m}"))),
        SocialError::InsufficientScopes(m) => {
            Some(hard(format!("the connection lacks the permission it needs: {m}")))
        }
        SocialError::TokenExpired => Some(hard("the access token expired; reconnect the account".into())),
        SocialError::RateLimited(secs) if allow_cooling => {
            let wait = i64::from(*secs).max(MIN_COOLING_SECS);
            Some(Halt {
                kind: HaltKind::Cooling,
                reason: format!("rate limited by the platform (retry after {secs}s)"),
                since: now,
                until: Some(now + Duration::seconds(wait)),
            })
        }
        SocialError::PlatformError(m) => {
            let lower = m.to_lowercase();
            if lower.contains("429") || lower.contains("rate_limit") || lower.contains("too many requests") {
                return allow_cooling.then(|| Halt {
                    kind: HaltKind::Cooling,
                    reason: format!("rate limited by the platform: {}", m.chars().take(200).collect::<String>()),
                    since: now,
                    until: Some(now + Duration::seconds(MIN_COOLING_SECS)),
                });
            }
            // Affirmative spam flags are real signals even though the word
            // itself sits inside an identifier ("is_spam=true"). Whitespace
            // is squashed so `"spam": true` and `"spam":true` both match.
            let squashed: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
            if HARD_FLAGS.iter().any(|f| squashed.contains(f)) {
                return Some(hard(format!("the platform signalled a block risk: {}", m.chars().take(300).collect::<String>())));
            }
            HARD_WORDS
                .iter()
                .any(|w| hard_word_hit(&lower, w))
            .then(|| hard(format!("the platform signalled a block risk: {}", m.chars().take(300).collect::<String>())))
        }
        _ => None,
    }
}

/// Every account's halt, persisted.
#[derive(Debug, Default)]
pub struct HaltBook {
    path: Option<PathBuf>,
    map: HashMap<String, Halt>,
}

impl HaltBook {
    /// In-memory only (tests).
    pub fn new() -> Self {
        Self::default()
    }

    /// Load from `path`; a missing file is an empty book. An unreadable file is
    /// an error: guessing "nobody is halted" could resume a stopped account.
    pub fn load(path: &Path) -> Result<Self, String> {
        let map = match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self { path: Some(path.to_path_buf()), map })
    }

    /// The halt in force for `account_id` at `now`, if any.
    pub fn active(&self, account_id: &str, now: DateTime<Utc>) -> Option<&Halt> {
        self.map.get(account_id).filter(|h| h.is_active(now))
    }

    /// Record a halt. A hard halt is never replaced by a cooling one. Returns
    /// true when this changed what was in force (so the operator is told once).
    pub fn set(&mut self, account_id: &str, halt: Halt, now: DateTime<Utc>) -> bool {
        if let Some(cur) = self.active(account_id, now) {
            if cur.kind == HaltKind::Hard || (halt.kind == HaltKind::Cooling && cur.kind == HaltKind::Cooling) {
                return false;
            }
        }
        self.map.insert(account_id.to_string(), halt);
        self.save();
        true
    }

    /// Lift an account's halt. True when there was one.
    pub fn clear(&mut self, account_id: &str) -> bool {
        let had = self.map.remove(account_id).is_some();
        if had {
            self.save();
        }
        had
    }

    /// Halts in force now, for the operator surfaces.
    pub fn all_active(&self, now: DateTime<Utc>) -> Vec<(String, Halt)> {
        let mut v: Vec<_> = self
            .map
            .iter()
            .filter(|(_, h)| h.is_active(now))
            .map(|(k, h)| (k.clone(), h.clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("tmp");
        if let Ok(json) = serde_json::to_string_pretty(&self.map) {
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        "2026-12-06T10:00:00Z".parse().unwrap()
    }

    #[test]
    fn rejected_credentials_and_block_wording_halt_hard() {
        for e in [
            SocialError::AuthFailed("zernio auth HTTP 401".into()),
            SocialError::TokenExpired,
            SocialError::InsufficientScopes("instagram_manage_engagement".into()),
            SocialError::PlatformError("Your account has been temporarily blocked from posting".into()),
            SocialError::PlatformError("account suspended for spam".into()),
            SocialError::PlatformError("zernio HTTP 402 payment_required".into()),
            SocialError::PlatformError("linkedin_reconnect_required".into()),
        ] {
            let h = classify(&e, now(), true).unwrap_or_else(|| panic!("no halt for {e}"));
            assert_eq!(h.kind, HaltKind::Hard, "{e}");
            assert!(h.until.is_none());
        }
    }

    #[test]
    fn a_scope_error_is_a_capability_gap_not_a_rejected_credential() {
        // Meta answers a missing OAuth scope with HTTP 403 "Application does
        // not have permission for this action" — the token authenticated, so
        // the account is healthy and must not be halted.
        let e = SocialError::AuthFailed(
            "meta HTTP 403: Application does not have permission for this action".into(),
        );
        assert!(classify(&e, now(), true).is_none());
        assert!(classify(&e, now(), false).is_none());
        // A genuine credential rejection on the same provider still halts.
        let dead = SocialError::AuthFailed("meta auth error Some(190): session invalid".into());
        assert_eq!(classify(&dead, now(), true).unwrap().kind, HaltKind::Hard);
    }

    #[test]
    fn a_rate_limit_cools_for_at_least_an_hour_and_never_on_a_read() {
        let h = classify(&SocialError::RateLimited(60), now(), true).unwrap();
        assert_eq!(h.kind, HaltKind::Cooling);
        assert_eq!(h.until, Some(now() + Duration::seconds(MIN_COOLING_SECS)));
        let buffer = SocialError::PlatformError(
            r#"buffer HTTP 429 Too Many Requests: {"code":"RATE_LIMIT_EXCEEDED"}"#.into(),
        );
        assert_eq!(classify(&buffer, now(), true).unwrap().kind, HaltKind::Cooling);
        assert!(classify(&buffer, now(), false).is_none(), "a throttled read must not stop posting");
        assert!(classify(&SocialError::RateLimited(5), now(), false).is_none());
    }

    #[test]
    fn negated_and_identifier_reads_of_hard_words_do_not_halt() {
        // The 2026-12-10 incident: a post read back "is_spam=false" tripped
        // the substring match on "spam" and hard-halted the account.
        for m in [
            "post fe71651a read back as verification_status=\"pending\" is_spam=false is_deleted=false",
            "{\"is_spam\": false, \"is_deleted\": false}",
            "flag status: spam\": false",
            "account is not spam",
            "no spam reports",
        ] {
            assert!(
                classify(&SocialError::PlatformError(m.into()), now(), true).is_none(),
                "{m} must not halt"
            );
        }
    }

    #[test]
    fn affirmative_hard_words_and_spam_flags_still_halt() {
        for m in [
            "account suspended for spam",
            "post read back as is_spam=true is_deleted=false",
            "{\"spam\": true}",
            "Your account has been temporarily blocked from posting",
            "policy violation detected",
        ] {
            let h = classify(&SocialError::PlatformError(m.into()), now(), true)
                .unwrap_or_else(|| panic!("no halt for {m}"));
            assert_eq!(h.kind, HaltKind::Hard, "{m}");
        }
    }

    #[test]
    fn failures_that_say_nothing_about_the_account_do_not_halt() {
        for e in [
            SocialError::InvalidMedia("too large".into()),
            SocialError::NotFound("post".into()),
            SocialError::Refused("daily cap reached".into()),
            SocialError::PlatformError("duplicate content".into()),
            SocialError::PlatformError("internal server error".into()),
        ] {
            assert!(classify(&e, now(), true).is_none(), "{e}");
        }
    }

    #[test]
    fn a_cooling_halt_ends_by_itself_and_a_hard_one_does_not() {
        let mut book = HaltBook::new();
        let cool = classify(&SocialError::RateLimited(1), now(), true).unwrap();
        assert!(book.set("x", cool, now()));
        assert!(book.active("x", now()).is_some());
        assert!(book.active("x", now() + Duration::seconds(MIN_COOLING_SECS + 1)).is_none());
        let hard = classify(&SocialError::AuthFailed("401".into()), now(), true).unwrap();
        assert!(book.set("y", hard, now()));
        assert!(book.active("y", now() + Duration::days(30)).is_some());
        assert!(book.clear("y"));
        assert!(book.active("y", now()).is_none());
    }

    #[test]
    fn a_hard_halt_is_not_downgraded_and_a_repeat_is_not_news() {
        let mut book = HaltBook::new();
        let hard = classify(&SocialError::AuthFailed("401".into()), now(), true).unwrap();
        assert!(book.set("a", hard, now()));
        let cool = classify(&SocialError::RateLimited(1), now(), true).unwrap();
        assert!(!book.set("a", cool.clone(), now()), "cooling must not replace hard");
        let mut b = HaltBook::new();
        assert!(b.set("a", cool.clone(), now()));
        assert!(!b.set("a", cool, now()), "the second rate limit is not a new halt");
    }

    #[test]
    fn halts_survive_a_restart_and_an_unreadable_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("social").join("halts.json");
        let mut book = HaltBook::load(&path).unwrap();
        let hard = classify(&SocialError::AuthFailed("403 locked".into()), now(), true).unwrap();
        book.set("fb", hard.clone(), now());
        let again = HaltBook::load(&path).unwrap();
        assert_eq!(again.active("fb", now()), Some(&hard));
        std::fs::write(&path, "not json").unwrap();
        assert!(HaltBook::load(&path).is_err(), "never guess that nobody is halted");
    }
}

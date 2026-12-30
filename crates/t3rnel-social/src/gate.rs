// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Content gates every post passes, whoever calls the fabric.
//!
//! Two layers:
//! - [`static_findings`]: pure checks (secrets, drafting notes, blocked links,
//!   link count, duplicate wording against the account's own history). Run
//!   before anything is written, so a refused post leaves no record holding
//!   the offending text.
//! - [`EgressGate`]: the sentinel checkpoint, asked at send time. It is the
//!   last step because it is the slow one, and fail-closed: a gate that cannot
//!   answer means nothing goes out.

use async_trait::async_trait;
use chrono::{Duration, Utc};

use crate::error::{SocialError, SocialResult, VERIFICATION_FAILED};
use crate::queue::Queue;
use crate::types::{AttemptOutcome, DestinationRecord, DestinationState, PostClass};

/// Share of a new post's 4-word phrases that may already appear in one earlier
/// post before it counts as the same wording. Promotional copy is held tighter
/// because repeated pitches are what get accounts flagged: the pitch that was
/// flagged as spam (20 Nov 2026) shared 51% and went out an hour apart.
pub const PLAIN_OVERLAP_MAX: f64 = 0.5;
pub const PROMO_OVERLAP_MAX: f64 = 0.35;
/// How far back wording is compared. An advert states the same few facts every
/// time, so it is compared with the last days only: against 90 days of its own
/// history every advert ends up refused.
pub const DUPLICATE_WINDOW_DAYS: i64 = 90;
pub const PROMO_WINDOW_DAYS: i64 = 3;

/// What the sentinel said about one piece of text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressVerdict {
    Allow,
    /// The text was judged and refused. Never retried as written.
    Refuse(Vec<String>),
    /// The gate could not judge (unreachable, errored, no signed key). Nothing
    /// goes out; the post is held and tried again later.
    Down(String),
}

#[async_trait]
pub trait EgressGate: Send + Sync {
    /// `content_type` is the sentinel's own vocabulary: `social_post` for
    /// organic posts, `publish` for promotional ones.
    ///
    /// `evidence` is the source the post is built from, or empty. The
    /// sentinel's semantic reviewer refuses claims it cannot support and sees
    /// only the post and this context, so without the source every specific
    /// claim about a real repository or product was refused.
    async fn check(&self, text: &str, content_type: &str, account_id: &str, evidence: &str)
        -> EgressVerdict;
}

/// The sentinel content type for a post. A post that names one of our
/// products is held to the sentinel's `publish` rules, which check product
/// claims against the approved facts, whatever class the caller gave it: under
/// `social_post` the same accurate sentence ("an agent-first operating system
/// ... open source") is refused as an unverified claim, and a caller cannot be
/// relied on to remember to say "promo".
pub fn content_type_for(class: PostClass, text: &str) -> &'static str {
    if class == PostClass::Promo || names_a_product(text) {
        "publish"
    } else {
        "social_post"
    }
}

/// Our product names all carry the `T3rnel` prefix (T3rnel Agent OS, T3rnel
/// WavePay, ...).
pub fn names_a_product(text: &str) -> bool {
    text.to_lowercase().contains("t3rnel")
}

/// Could this earlier record have reached a platform? Wording we may already
/// have sent counts against a new post; wording the sentinel or a budget gate
/// stopped before any provider call never left the machine, so it must not
/// block its own corrected resubmission. A record that was published, accepted,
/// unconfirmed, or failed *after* a provider call began counts.
///
/// A post that failed its platform's verification puzzle does not count: it
/// was never public and was deleted, and counting it refused the next advert
/// for the same product.
pub fn may_have_reached_a_platform(record: &DestinationRecord) -> bool {
    if record.state == DestinationState::Failed
        && record
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with(VERIFICATION_FAILED))
    {
        return false;
    }
    if matches!(
        record.state,
        DestinationState::Published | DestinationState::Unconfirmed | DestinationState::InFlight
    ) {
        return true;
    }
    record.attempt_chain.iter().any(|a| {
        a.provider != "sentinel"
            && a.provider != "none"
            // "all" only sums up the attempts before it, which speak for themselves.
            && a.provider != "all"
            && !matches!(a.outcome, AttemptOutcome::Refused | AttemptOutcome::NotSent)
    })
}

fn text_of(record: &DestinationRecord) -> Option<&str> {
    record.content_json.as_ref()?.get("text")?.as_str()
}

/// Pure findings for `text` about to go out as `class` with `content_hash`,
/// judged against the account's earlier records. Empty means the text may go.
pub fn static_findings(
    text: &str,
    class: PostClass,
    content_hash: &str,
    history: &[DestinationRecord],
) -> Vec<String> {
    let mut out = social_guard::check_egress(text);
    let (limit, window) = if class == PostClass::Promo {
        (PROMO_OVERLAP_MAX, PROMO_WINDOW_DAYS)
    } else {
        (PLAIN_OVERLAP_MAX, DUPLICATE_WINDOW_DAYS)
    };
    let compared_since = Utc::now() - Duration::days(window);
    for earlier in history {
        if earlier.content_hash == content_hash {
            out.push(format!("identical to an earlier post ({})", earlier.id));
            break;
        }
        if earlier.created_at < compared_since {
            continue;
        }
        if let Some(old) = text_of(earlier) {
            let shared = social_guard::overlap(text, old);
            if shared > limit {
                out.push(format!(
                    "{:.0}% of its wording was already posted ({}); the limit is {:.0}%",
                    shared * 100.0,
                    earlier.id,
                    limit * 100.0
                ));
                break;
            }
        }
    }
    out
}

/// Run the static findings for a new post against the account's history.
pub async fn check_new_post(
    queue: &Queue,
    account_id: &str,
    text: &str,
    class: PostClass,
    content_hash: &str,
) -> SocialResult<()> {
    let since = Utc::now() - Duration::days(DUPLICATE_WINDOW_DAYS);
    let mut history = queue.recent_for_account(account_id, since).await?;
    history.retain(may_have_reached_a_platform);
    let findings = static_findings(text, class, content_hash, &history);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(SocialError::Refused(findings.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promo_is_always_judged_under_publish_rules() {
        assert_eq!(content_type_for(PostClass::Promo, "anything at all"), "publish");
    }

    #[test]
    fn a_post_naming_a_product_is_judged_under_publish_rules_whatever_its_class() {
        for class in [PostClass::OrganicMaterial, PostClass::Manual, PostClass::Reply] {
            assert_eq!(content_type_for(class, "T3rnel Agent OS is open source"), "publish", "{class:?}");
            assert_eq!(content_type_for(class, "why t3rnel exists"), "publish", "case must not matter");
        }
    }

    #[test]
    fn a_post_about_something_else_stays_a_social_post() {
        assert_eq!(content_type_for(PostClass::OrganicMaterial, "A trending repo for diagrams."), "social_post");
        assert_eq!(content_type_for(PostClass::Manual, ""), "social_post");
    }

    fn record(state: DestinationState, attempts: Vec<(&str, AttemptOutcome)>) -> DestinationRecord {
        let now = chrono::Utc::now();
        DestinationRecord {
            id: "r".into(),
            content_hash: "h".into(),
            account_id: "a".into(),
            platform: "x".into(),
            provider: None,
            class: PostClass::Manual,
            state,
            scheduled_for: None,
            attempt_chain: attempts
                .into_iter()
                .map(|(p, o)| crate::types::Attempt {
                    provider: p.into(),
                    started_at: now,
                    outcome: o,
                    pending_data: None,
                })
                .collect(),
            platform_post_id: None,
            platform_url: None,
            last_error: None,
            content_json: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn what_a_gate_stopped_never_left_the_machine_and_does_not_block_a_resubmission() {
        assert!(!may_have_reached_a_platform(&record(DestinationState::Failed, vec![("sentinel", AttemptOutcome::Failed)])));
        assert!(!may_have_reached_a_platform(&record(DestinationState::Queued, vec![("buffer", AttemptOutcome::Refused)])));
        assert!(!may_have_reached_a_platform(&record(DestinationState::Failed, vec![("none", AttemptOutcome::Failed)])));
        assert!(!may_have_reached_a_platform(&record(DestinationState::Failed, vec![])));
    }

    #[test]
    fn a_post_that_was_never_submitted_does_not_block_a_retry() {
        let failed_upload = record(
            DestinationState::Failed,
            vec![("meta", AttemptOutcome::Refused), ("zernio", AttemptOutcome::NotSent)],
        );
        assert!(!may_have_reached_a_platform(&failed_upload));
        let every_route_refused = record(
            DestinationState::Failed,
            vec![("meta", AttemptOutcome::Refused), ("all", AttemptOutcome::Failed)],
        );
        assert!(!may_have_reached_a_platform(&every_route_refused));
    }

    #[test]
    fn anything_that_may_have_been_sent_still_counts() {
        assert!(may_have_reached_a_platform(&record(DestinationState::Published, vec![("buffer", AttemptOutcome::Published)])));
        assert!(may_have_reached_a_platform(&record(DestinationState::Unconfirmed, vec![("buffer", AttemptOutcome::Unconfirmed)])));
        assert!(may_have_reached_a_platform(&record(DestinationState::InFlight, vec![])));
        // Failed after a provider call began: the platform may still hold it.
        assert!(may_have_reached_a_platform(&record(DestinationState::Failed, vec![("zernio", AttemptOutcome::Failed)])));
    }

    #[test]
    fn a_post_deleted_after_a_failed_puzzle_does_not_block_the_next_one() {
        let mut failed = record(DestinationState::Failed, vec![("moltbook", AttemptOutcome::Failed)]);
        assert!(may_have_reached_a_platform(&failed), "any other failure still counts");
        failed.last_error = Some(SocialError::Verification("no reader".into()).to_string());
        assert!(!may_have_reached_a_platform(&failed));
    }

    /// `n` distinct words; the first `shared` of them are the same every time.
    fn wording(shared: usize, n: usize, tag: &str) -> String {
        (0..n)
            .map(|i| if i < shared { format!("same{i}") } else { format!("{tag}{i}") })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn published(text: &str, days_ago: i64) -> DestinationRecord {
        let mut r = record(DestinationState::Published, vec![]);
        r.content_json = Some(serde_json::json!({ "text": text }));
        r.created_at = Utc::now() - Duration::days(days_ago);
        r
    }

    #[test]
    fn an_advert_is_compared_with_the_last_days_only() {
        let (new, old) = (wording(60, 100, "new"), wording(60, 100, "old"));
        let findings = |class, days| static_findings(&new, class, "h2", &[published(&old, days)]);
        let recent = findings(PostClass::Promo, 1);
        assert!(recent.len() == 1 && recent[0].contains("already posted"), "{recent:?}");
        assert_eq!(findings(PostClass::Promo, 4), Vec::<String>::new());
        // An ordinary post has no fixed facts to repeat: 90 days still apply.
        assert_eq!(findings(PostClass::OrganicMaterial, 4).len(), 1);
    }

    #[test]
    fn an_advert_may_share_a_third_of_its_phrases_but_not_half() {
        let old = published(&wording(100, 100, "x"), 1);
        let share = |n| static_findings(&wording(n, 100, "new"), PostClass::Promo, "h2", std::slice::from_ref(&old));
        assert_eq!(share(33), Vec::<String>::new());
        assert_eq!(share(51).len(), 1, "the share of the pitch flagged as spam");
    }

    #[test]
    fn the_same_text_is_refused_however_old_it_is() {
        let text = wording(100, 100, "x");
        let found = static_findings(&text, PostClass::Promo, "h", &[published(&text, 60)]);
        assert!(found.len() == 1 && found[0].contains("identical"), "{found:?}");
    }
}

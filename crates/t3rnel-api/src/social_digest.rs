// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! The periodic all-networks digest.
//!
//! One report covering every social account: what was posted, what failed or
//! was refused, where each account stands on the platform (karma, followers,
//! posts, comments) and how that moved since the last digest, and the
//! sentinel's blocks. It is sent on a schedule whether or not anything was
//! posted. A flat line is the signal: when "posts" stops moving, posting has
//! stalled, which a digest of only successful posts could never show.
//!
//! The functions here are pure so the whole report is testable without a
//! network; `SocialFabric` supplies the data and sends the envelopes.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use t3rnel_social::types::{DestinationRecord, DestinationState};

/// What the platform itself reports about an account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub karma: Option<i64>,
    pub followers: Option<i64>,
    pub following: Option<i64>,
    pub posts: Option<i64>,
    pub comments: Option<i64>,
}

impl Stats {
    /// From a provider's `account_status` answer. A key a platform does not
    /// report is `None`, never zero: zero would claim the account is empty.
    pub fn from_value(v: &Value) -> Stats {
        let n = |k: &str| v.get(k).and_then(Value::as_i64);
        Stats {
            karma: n("karma"),
            followers: n("followers"),
            following: n("following"),
            posts: n("posts"),
            comments: n("comments"),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Stats::default()
    }
}

/// Posts and failures the fabric itself recorded for one account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub published: usize,
    pub failed: usize,
    pub unconfirmed: usize,
    pub sentinel_refused: usize,
    pub last_post_at: Option<DateTime<Utc>>,
    pub last_post_url: Option<String>,
    pub last_error: Option<String>,
}

pub fn count_records(records: &[DestinationRecord], account_id: &str, since: DateTime<Utc>) -> Counts {
    let mut c = Counts::default();
    for r in records.iter().filter(|r| r.account_id == account_id) {
        if r.state == DestinationState::Published
            && c.last_post_at.map_or(true, |t| r.updated_at > t)
        {
            c.last_post_at = Some(r.updated_at);
            c.last_post_url = r.platform_url.clone();
        }
        if r.updated_at < since {
            continue;
        }
        match r.state {
            DestinationState::Published => c.published += 1,
            DestinationState::Unconfirmed => c.unconfirmed += 1,
            DestinationState::Failed => {
                c.failed += 1;
                let err = r.last_error.clone().unwrap_or_default();
                if err.contains("refused by the sentinel") {
                    c.sentinel_refused += 1;
                }
                if !err.is_empty() {
                    c.last_error = Some(err);
                }
            }
            _ => {}
        }
    }
    c
}

/// Everything the digest says about one account.
#[derive(Debug, Clone)]
pub struct AccountDigest {
    pub account_id: String,
    pub platform: String,
    pub counts: Counts,
    pub stats: Option<Stats>,
    pub previous: Option<Stats>,
    pub stats_error: Option<String>,
    /// `social.budget` view: posts left today, posts of the class left today.
    pub account_left: u32,
    pub class_left: Option<u32>,
    pub paused: bool,
}

/// Whether a quiet period `start`..`end` (local `HH:MM`, may wrap midnight)
/// covers `now`. Empty or unparseable bounds mean never quiet.
pub fn in_quiet_hours(now: DateTime<Utc>, utc_offset_hours: i32, start: &str, end: &str) -> bool {
    let (Some(s), Some(e)) = (parse_hm(start), parse_hm(end)) else {
        return false;
    };
    if s == e {
        return false;
    }
    let local = now + Duration::hours(utc_offset_hours as i64);
    let m = local.hour() * 60 + local.minute();
    if s < e {
        m >= s && m < e
    } else {
        m >= s || m < e
    }
}

fn parse_hm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// Is a digest due? Never sent before counts as due.
pub fn is_due(last_sent: Option<DateTime<Utc>>, now: DateTime<Utc>, period_hours: u32) -> bool {
    last_sent.map_or(true, |t| now - t >= Duration::hours(period_hours.max(1) as i64))
}

/// The sentinel's blocks since `since`, by caller. Lines that do not parse are
/// skipped; a file that is mostly unparseable would show as zero blocks, so the
/// caller also gets the number of lines read.
pub fn blocked_by_caller(audit: &str, since: DateTime<Utc>) -> (BTreeMap<String, usize>, usize) {
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    let mut read = 0;
    for line in audit.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        read += 1;
        if v["verdict"].as_str() != Some("block") || v["env"].as_str() == Some("test") {
            continue;
        }
        let Some(ts) = v["ts"].as_str().and_then(|t| DateTime::parse_from_rfc3339(t).ok()) else {
            continue;
        };
        if ts.with_timezone(&Utc) < since {
            continue;
        }
        let caller = v["caller"].as_str().filter(|c| !c.is_empty()).unwrap_or("unknown");
        *by.entry(caller.to_string()).or_default() += 1;
    }
    (by, read)
}

fn delta(now: Option<i64>, before: Option<i64>) -> String {
    match (now, before) {
        (Some(n), Some(b)) if n != b => format!(" ({:+})", n - b),
        _ => String::new(),
    }
}

fn stat_line(a: &AccountDigest) -> String {
    let Some(s) = &a.stats else {
        return match &a.stats_error {
            Some(e) => format!("stats unavailable: {}", e.chars().take(90).collect::<String>()),
            None => "platform stats not reported by this provider".to_string(),
        };
    };
    let p = a.previous.clone().unwrap_or_default();
    let mut parts = Vec::new();
    for (label, now, before) in [
        ("karma", s.karma, p.karma),
        ("followers", s.followers, p.followers),
        ("following", s.following, p.following),
        ("posts", s.posts, p.posts),
        ("comments", s.comments, p.comments),
    ] {
        if let Some(n) = now {
            parts.push(format!("{label} {n}{}", delta(now, before)));
        }
    }
    if parts.is_empty() {
        "platform stats not reported by this provider".to_string()
    } else {
        parts.join(" · ")
    }
}

/// Did this account post in the period? `None` = cannot tell yet.
///
/// The fabric's own records are the truth for accounts it publishes for. An
/// account driven by another plugin leaves no fabric record, so the platform's
/// own post counter decides, but only against a baseline from an earlier
/// digest: the first digest has none, and calling that "no posts" would be a
/// false alarm.
pub fn posted_in_period(a: &AccountDigest) -> Option<bool> {
    if a.counts.published > 0 {
        return Some(true);
    }
    match (&a.stats, &a.previous) {
        (Some(s), Some(p)) => match (s.posts, p.posts) {
            (Some(n), Some(b)) => Some(n > b),
            _ => Some(false),
        },
        (Some(s), None) if s.posts.is_some() => None,
        _ => Some(false),
    }
}

fn local_label(now: DateTime<Utc>, offset: i32) -> String {
    (now + Duration::hours(offset as i64)).format("%H:%M").to_string()
}

struct Header<'a> {
    period_hours: u32,
    now: DateTime<Utc>,
    offset: i32,
    blocked: &'a Option<(BTreeMap<String, usize>, usize)>,
}

fn render(accounts: &[AccountDigest], h: &Header, full: bool) -> String {
    let mut out = format!(
        "📊 Social digest: last {}h, as of {}\n",
        h.period_hours,
        local_label(h.now, h.offset)
    );
    let mut stalled = Vec::new();
    for a in accounts {
        let c = &a.counts;
        out.push_str(&format!("\n*{}* ({})\n", a.account_id, a.platform));
        let mut line = format!("  {} posted", c.published);
        if c.failed > 0 {
            line.push_str(&format!(", {} failed", c.failed));
        }
        if c.sentinel_refused > 0 {
            line.push_str(&format!(" ({} refused by the sentinel)", c.sentinel_refused));
        }
        if c.unconfirmed > 0 {
            line.push_str(&format!(", {} unconfirmed", c.unconfirmed));
        }
        out.push_str(&line);
        out.push('\n');
        out.push_str(&format!("  {}\n", stat_line(a)));
        if let Some(t) = c.last_post_at {
            out.push_str(&format!(
                "  last post {} {}\n",
                local_label(t, h.offset),
                c.last_post_url.clone().unwrap_or_default()
            ));
        }
        if full {
            let class = a.class_left.map_or("no cap".to_string(), |n| n.to_string());
            out.push_str(&format!(
                "  limits: {} left today, {} of its class{}\n",
                a.account_left,
                class,
                if a.paused { ", PAUSED" } else { "" }
            ));
            if let Some(e) = &c.last_error {
                out.push_str(&format!("  last error: {}\n", e.chars().take(160).collect::<String>()));
            }
        }
        if posted_in_period(a) == Some(false) && !a.paused {
            stalled.push(a.account_id.clone());
        }
    }
    if let Some((by, read)) = h.blocked {
        let total: usize = by.values().sum();
        let detail = by.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
        out.push_str(&format!(
            "\nSentinel blocked: {total}{}\n",
            if total > 0 { format!(" ({detail})") } else if *read == 0 { " (audit unreadable)".into() } else { String::new() }
        ));
    }
    if !stalled.is_empty() {
        out.push_str(&format!(
            "\n⚠ No posts in the last {}h: {}\n",
            h.period_hours,
            stalled.join(", ")
        ));
    }
    out
}

/// The plain report for WhatsApp: what happened and where each account stands,
/// without limits or thresholds.
pub fn render_whatsapp(
    accounts: &[AccountDigest],
    period_hours: u32,
    now: DateTime<Utc>,
    offset: i32,
    blocked: &Option<(BTreeMap<String, usize>, usize)>,
) -> String {
    render(accounts, &Header { period_hours, now, offset, blocked }, false)
}

/// The full report for Slack: the same plus limits, thresholds and errors.
pub fn render_slack(
    accounts: &[AccountDigest],
    period_hours: u32,
    now: DateTime<Utc>,
    offset: i32,
    blocked: &Option<(BTreeMap<String, usize>, usize)>,
) -> String {
    render(accounts, &Header { period_hours, now, offset, blocked }, true)
}

/// Persisted between runs: when the last digest went out, and the stats it
/// showed, so the next one can say how they moved.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DigestState {
    pub last_sent: Option<DateTime<Utc>>,
    pub stats: BTreeMap<String, Stats>,
}

impl DigestState {
    pub fn load(path: &std::path::Path) -> Result<DigestState, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DigestState::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use t3rnel_social::types::PostClass;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn rec(account: &str, state: DestinationState, at: &str, err: Option<&str>, url: Option<&str>) -> DestinationRecord {
        DestinationRecord {
            id: format!("{account}-{at}"),
            content_hash: "h".into(),
            account_id: account.into(),
            platform: "x".into(),
            provider: None,
            class: PostClass::Manual,
            state,
            scheduled_for: None,
            attempt_chain: vec![],
            platform_post_id: None,
            platform_url: url.map(str::to_string),
            last_error: err.map(str::to_string),
            content_json: None,
            created_at: t(at),
            updated_at: t(at),
        }
    }

    fn acct(id: &str, platform: &str) -> AccountDigest {
        AccountDigest {
            account_id: id.into(),
            platform: platform.into(),
            counts: Counts::default(),
            stats: None,
            previous: None,
            stats_error: None,
            account_left: 5,
            class_left: Some(3),
            paused: false,
        }
    }

    #[test]
    fn stats_read_what_the_platform_reports_and_never_invent_zero() {
        let s = Stats::from_value(&json!({"karma": 680, "followers": 55, "posts": 393}));
        assert_eq!((s.karma, s.followers, s.posts), (Some(680), Some(55), Some(393)));
        assert_eq!((s.following, s.comments), (None, None), "an unreported figure is not zero");
        assert!(Stats::from_value(&json!({})).is_empty());
    }

    #[test]
    fn records_are_counted_per_account_and_period() {
        let since = t("2026-12-04T08:00:00Z");
        let rs = vec![
            rec("a", DestinationState::Published, "2026-12-04T09:00:00Z", None, Some("https://x/1")),
            rec("a", DestinationState::Published, "2026-12-04T05:00:00Z", None, Some("https://x/old")),
            rec("a", DestinationState::Failed, "2026-12-04T09:10:00Z", Some("refused by the sentinel: unverified claim"), None),
            rec("a", DestinationState::Failed, "2026-12-04T09:20:00Z", Some("platform error: 401"), None),
            rec("a", DestinationState::Unconfirmed, "2026-12-04T09:30:00Z", None, None),
            rec("b", DestinationState::Published, "2026-12-04T09:40:00Z", None, None),
        ];
        let c = count_records(&rs, "a", since);
        assert_eq!((c.published, c.failed, c.unconfirmed, c.sentinel_refused), (1, 2, 1, 1));
        assert_eq!(c.last_post_url.as_deref(), Some("https://x/1"), "the newest post, not an old one");
        assert_eq!(c.last_error.as_deref(), Some("platform error: 401"));
        assert_eq!(count_records(&rs, "nobody", since), Counts::default());
    }

    #[test]
    fn quiet_hours_wrap_midnight_and_use_the_local_offset() {
        // 22:00 to 06:00 local, UTC+2.
        let q = |utc: &str| in_quiet_hours(t(utc), 2, "22:00", "06:00");
        assert!(q("2026-12-04T21:00:00Z"), "23:00 local is quiet");
        assert!(q("2026-12-04T02:00:00Z"), "04:00 local is quiet");
        assert!(!q("2026-12-04T05:00:00Z"), "07:00 local is not");
        assert!(!q("2026-12-04T11:00:00Z"), "13:00 local is not");
        assert!(q("2026-12-04T20:00:00Z"), "22:00 local is the first quiet minute");
        assert!(!q("2026-12-04T04:00:00Z"), "06:00 local is the first loud minute");
        // A same-day window, and the never-quiet cases.
        assert!(in_quiet_hours(t("2026-12-04T10:00:00Z"), 0, "09:00", "11:00"));
        assert!(!in_quiet_hours(t("2026-12-04T12:00:00Z"), 0, "09:00", "11:00"));
        assert!(!in_quiet_hours(t("2026-12-04T10:00:00Z"), 0, "", ""));
        assert!(!in_quiet_hours(t("2026-12-04T10:00:00Z"), 0, "09:00", "09:00"));
        assert!(!in_quiet_hours(t("2026-12-04T10:00:00Z"), 0, "25:00", "06:00"), "an invalid bound is never quiet");
    }

    #[test]
    fn a_digest_is_due_after_the_period_and_never_sent_is_due() {
        let now = t("2026-12-04T10:00:00Z");
        assert!(is_due(None, now, 2));
        assert!(!is_due(Some(t("2026-12-04T08:30:00Z")), now, 2));
        assert!(is_due(Some(t("2026-12-04T08:00:00Z")), now, 2), "exactly the period is due");
        assert!(is_due(Some(t("2026-12-04T09:00:00Z")), now, 0), "a zero period is clamped to one hour");
    }

    #[test]
    fn sentinel_blocks_are_counted_by_caller_within_the_period_and_never_for_tests() {
        let audit = [
            r#"{"ts":"2026-12-04T09:00:00Z","verdict":"block","env":"prod","caller":"org.t3rnel.social"}"#,
            r#"{"ts":"2026-12-04T09:05:00Z","verdict":"block","env":"prod","caller":"org.t3rnel.social"}"#,
            r#"{"ts":"2026-12-04T09:06:00Z","verdict":"block","env":"prod","caller":"t3rnel-social"}"#,
            r#"{"ts":"2026-12-04T09:07:00Z","verdict":"allow","env":"prod","caller":"t3rnel-social"}"#,
            r#"{"ts":"2026-12-04T09:08:00Z","verdict":"block","env":"test","caller":"selftest"}"#,
            r#"{"ts":"2026-12-04T05:00:00Z","verdict":"block","env":"prod","caller":"old"}"#,
            "not json at all",
            "",
        ]
        .join("\n");
        let (by, read) = blocked_by_caller(&audit, t("2026-12-04T08:00:00Z"));
        assert_eq!(by.get("org.t3rnel.social"), Some(&2));
        assert_eq!(by.get("t3rnel-social"), Some(&1));
        assert_eq!(by.len(), 2, "allows, test traffic and old blocks are not counted: {by:?}");
        assert_eq!(read, 6, "unparseable and blank lines are not counted as read");
    }

    #[test]
    fn the_report_shows_moves_since_the_last_digest_not_just_totals() {
        let mut a = acct("moltbook_main", "moltbook");
        a.stats = Some(Stats { karma: Some(680), followers: Some(55), following: Some(55), posts: Some(393), comments: Some(344) });
        a.previous = Some(Stats { karma: Some(675), followers: Some(55), following: Some(55), posts: Some(390), comments: Some(340) });
        let text = render_whatsapp(&[a], 2, t("2026-12-04T10:00:00Z"), 2, &None);
        assert!(text.contains("karma 680 (+5)"), "{text}");
        assert!(text.contains("posts 393 (+3)"), "{text}");
        assert!(text.contains("followers 55 ·"), "an unchanged figure shows no delta: {text}");
        assert!(!text.contains("followers 55 ("), "{text}");
        assert!(text.contains("as of 12:00"), "the label is local time: {text}");
    }

    #[test]
    fn whatsapp_is_plain_and_slack_carries_the_limits_and_errors() {
        let mut a = acct("x_t3ratech", "x");
        a.counts.failed = 1;
        a.counts.last_error = Some("buffer HTTP 401".into());
        a.paused = true;
        let wa = render_whatsapp(&[a.clone()], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        let sl = render_slack(&[a], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        for forbidden in ["limits:", "left today", "last error", "PAUSED"] {
            assert!(!wa.contains(forbidden), "WhatsApp must not carry {forbidden:?}: {wa}");
        }
        assert!(sl.contains("limits: 5 left today, 3 of its class, PAUSED"), "{sl}");
        assert!(sl.contains("last error: buffer HTTP 401"), "{sl}");
        assert!(wa.contains("1 failed") && sl.contains("1 failed"));
    }

    #[test]
    fn silence_is_flagged_using_the_platform_counter_when_the_fabric_has_no_record() {
        // An account driven by another plugin leaves no fabric record.
        let mut quiet = acct("moltbook_main", "moltbook");
        quiet.stats = Some(Stats { posts: Some(393), ..Default::default() });
        quiet.previous = Some(Stats { posts: Some(393), ..Default::default() });
        let mut busy = acct("moltbook_two", "moltbook");
        busy.stats = Some(Stats { posts: Some(400), ..Default::default() });
        busy.previous = Some(Stats { posts: Some(396), ..Default::default() });
        let mut paused = acct("paused_one", "x");
        paused.paused = true;
        let text = render_whatsapp(&[quiet, busy, paused], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        let warn = text.lines().find(|l| l.contains("No posts in the last")).expect("a warning line");
        assert!(warn.contains("moltbook_main"), "{warn}");
        assert!(!warn.contains("moltbook_two"), "an account whose counter moved posted: {warn}");
        assert!(!warn.contains("paused_one"), "a paused account is paused, not stalled: {warn}");
    }

    #[test]
    fn the_first_digest_has_no_baseline_so_a_platform_counter_alone_never_raises_the_alarm() {
        // Real false alarm: the first digest flagged a Moltbook account that had posted.
        let mut first = acct("moltbook_main", "moltbook");
        first.stats = Some(Stats { posts: Some(394), ..Default::default() });
        first.previous = None;
        assert_eq!(posted_in_period(&first), None);
        let text = render_whatsapp(&[first], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(!text.contains("No posts in the last"), "{text}");
        // But an account with no counter and no fabric post is still flagged.
        let mut blind = acct("instagram_t3ratech", "instagram");
        blind.stats_error = Some("timed out".into());
        assert_eq!(posted_in_period(&blind), Some(false));
        assert!(render_whatsapp(&[blind], 2, t("2026-12-04T10:00:00Z"), 0, &None).contains("No posts in the last"));
        // And a fabric-recorded post settles it whatever the counter says.
        let mut posted = acct("linkedin_teratech", "linkedin");
        posted.counts.published = 2;
        assert_eq!(posted_in_period(&posted), Some(true));
    }

    #[test]
    fn missing_stats_say_why_instead_of_showing_nothing_or_zero() {
        let mut a = acct("facebook_teratech", "facebook");
        a.stats_error = Some("zernio.com unreachable".into());
        let text = render_whatsapp(&[a], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(text.contains("stats unavailable: zernio.com unreachable"), "{text}");
        let none = render_whatsapp(&[acct("p", "x")], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(none.contains("platform stats not reported by this provider"), "{none}");
    }

    #[test]
    fn the_sentinel_line_shows_total_callers_and_an_unreadable_audit() {
        let mut by = BTreeMap::new();
        by.insert("org.t3rnel.social".to_string(), 20usize);
        by.insert("t3rnel-social".to_string(), 5);
        let text = render_slack(&[], 2, t("2026-12-04T10:00:00Z"), 0, &Some((by, 100)));
        assert!(text.contains("Sentinel blocked: 25 (org.t3rnel.social 20, t3rnel-social 5)"), "{text}");
        let zero = render_slack(&[], 2, t("2026-12-04T10:00:00Z"), 0, &Some((BTreeMap::new(), 100)));
        assert!(zero.contains("Sentinel blocked: 0"), "{zero}");
        let unreadable = render_slack(&[], 2, t("2026-12-04T10:00:00Z"), 0, &Some((BTreeMap::new(), 0)));
        assert!(unreadable.contains("audit unreadable"), "a missing audit must not read as zero blocks: {unreadable}");
        assert!(!render_slack(&[], 2, t("2026-12-04T10:00:00Z"), 0, &None).contains("Sentinel"));
    }

    #[test]
    fn state_round_trips_and_a_corrupt_file_is_an_error_not_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("digest-state.json");
        assert!(DigestState::load(&p).unwrap().last_sent.is_none(), "no file is a first run");
        let mut s = DigestState::default();
        s.last_sent = Some(t("2026-12-04T10:00:00Z"));
        s.stats.insert("a".into(), Stats { posts: Some(7), ..Default::default() });
        s.save(&p).unwrap();
        assert_eq!(DigestState::load(&p).unwrap().stats["a"].posts, Some(7));
        std::fs::write(&p, "{not json").unwrap();
        assert!(DigestState::load(&p).is_err(), "a corrupt state file must not silently resend history");
    }
}

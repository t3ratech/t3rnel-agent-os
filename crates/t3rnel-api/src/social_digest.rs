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
            && c.last_post_at.is_none_or(|t| r.updated_at > t)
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

// ---------------------------------------------------------------------------
// Results by source tag
// ---------------------------------------------------------------------------

/// The hashtags the system itself puts at the end of every post to say where
/// the post came from: (full name, short code). The full name is what is
/// printed (so it is also a real, searchable hashtag); the code is what the
/// planner keeps on its queue item.
pub const SOURCE_TAGS: &[(&str, &str)] = &[
    ("HackerNews", "HN"),
    ("GitHub", "GH"),
    ("Instagram", "IG"),
    ("TechNews", "NW"),
    ("StartupIdeas", "BI"),
    ("MarketResearch", "MR"),
    ("Opinion", "OP"),
    ("T3rnel", "AD"),
];

/// The full tag name for a short code (`"HN"` -> `"HackerNews"`) or for a name
/// already in full, matched without regard to case.
pub fn tag_name(code_or_name: &str) -> Option<&'static str> {
    SOURCE_TAGS
        .iter()
        .find(|(n, c)| n.eq_ignore_ascii_case(code_or_name) || c.eq_ignore_ascii_case(code_or_name))
        .map(|(n, _)| *n)
}

/// The source tag a post ends with: its last word, when that is one of ours.
/// Hashtags earlier in the post are the writer's topic tags, not the source.
pub fn source_tag_of(text: &str) -> Option<&'static str> {
    let last = text.split_whitespace().last()?;
    let tag = last.strip_prefix('#')?.trim_end_matches(|c: char| !c.is_alphanumeric());
    tag_name(tag)
}

/// One published post, reduced to what the tally needs. Engagement is `None`
/// where the platform's provider does not report it: unknown, never zero.
#[derive(Debug, Clone, PartialEq)]
pub struct TaggedPost {
    pub tag: Option<&'static str>,
    pub at: DateTime<Utc>,
    pub comments: Option<u64>,
    pub upvotes: Option<u64>,
}

/// One tag's results for one account.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TagRow {
    pub tag: String,
    /// Posts in the digest window.
    pub recent: u32,
    /// Posts in everything the tally looked at (the history window).
    pub total: u32,
    pub comments: u64,
    pub upvotes: u64,
    /// Posts of this tag whose engagement is known.
    pub measured: u32,
}

impl TagRow {
    pub fn avg_comments(&self) -> Option<f64> {
        (self.measured > 0).then(|| self.comments as f64 / self.measured as f64)
    }
    pub fn avg_upvotes(&self) -> Option<f64> {
        (self.measured > 0).then(|| self.upvotes as f64 / self.measured as f64)
    }
}

/// Group `posts` by source tag, most-posted first. Posts with no source tag
/// are returned as a separate count, not hidden.
pub fn tag_rows(posts: &[TaggedPost], since: DateTime<Utc>) -> (Vec<TagRow>, u32) {
    let mut by: BTreeMap<&'static str, TagRow> = BTreeMap::new();
    let mut untagged = 0;
    for p in posts {
        let Some(tag) = p.tag else {
            if p.at >= since {
                untagged += 1;
            }
            continue;
        };
        let row = by.entry(tag).or_insert_with(|| TagRow {
            tag: tag.to_string(),
            ..TagRow::default()
        });
        row.total += 1;
        if p.at >= since {
            row.recent += 1;
        }
        if p.comments.is_some() || p.upvotes.is_some() {
            row.measured += 1;
            row.comments += p.comments.unwrap_or(0);
            row.upvotes += p.upvotes.unwrap_or(0);
        }
    }
    let mut rows: Vec<TagRow> = by.into_values().collect();
    rows.sort_by(|a, b| b.total.cmp(&a.total).then(a.tag.cmp(&b.tag)));
    (rows, untagged)
}

/// The published posts of `account_id` among `records`, tagged from the post's
/// own `settings.source_tag` (the planner's code) when present, else from the
/// hashtag the text ends with. No engagement: these providers do not report it.
pub fn posts_from_records(records: &[DestinationRecord], account_id: &str) -> Vec<TaggedPost> {
    records
        .iter()
        .filter(|r| r.account_id == account_id && r.state == DestinationState::Published)
        .map(|r| {
            let content = r.content_json.as_ref();
            let by_code = content
                .and_then(|c| c.get("settings"))
                .and_then(|s| s.get("source_tag"))
                .and_then(Value::as_str)
                .and_then(tag_name);
            let by_text = content
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
                .and_then(source_tag_of);
            TaggedPost {
                tag: by_code.or(by_text),
                at: r.updated_at,
                comments: None,
                upvotes: None,
            }
        })
        .collect()
}

/// Posts from a provider's `recent_posts` answer (`{"posts": [{text, created_at,
/// comments, upvotes}]}`), tagged from the hashtag each text ends with.
pub fn posts_from_recent(v: &Value) -> Vec<TaggedPost> {
    v.get("posts")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter_map(|p| {
            let at = p
                .get("created_at")
                .and_then(Value::as_str)
                .and_then(|t| DateTime::parse_from_rfc3339(t).ok())?
                .with_timezone(&Utc);
            Some(TaggedPost {
                tag: p.get("text").and_then(Value::as_str).and_then(source_tag_of),
                at,
                comments: p.get("comments").and_then(Value::as_u64),
                upvotes: p.get("upvotes").and_then(Value::as_u64),
            })
        })
        .collect()
}

/// One account's tag results, ready to print.
#[derive(Debug, Clone)]
pub struct AccountTags {
    pub account_id: String,
    pub platform: String,
    pub rows: Vec<TagRow>,
    pub untagged_recent: u32,
    /// Why engagement is missing for this account, when it is.
    pub engagement_note: Option<String>,
}

/// The "Content by source" block. Accounts with nothing tagged are left out.
pub fn render_tags(accounts: &[AccountTags], history_days: i64) -> String {
    let shown: Vec<&AccountTags> = accounts.iter().filter(|a| !a.rows.is_empty()).collect();
    if shown.is_empty() {
        return String::new();
    }
    let mut out = format!("🏷 *Content by source* (this period · last {history_days} days)\n");
    let mut any_unmeasured = false;
    for a in shown {
        out.push_str(&format!("{} *{}*\n", platform_emoji(&a.platform), a.account_id));
        for r in &a.rows {
            let eng = match (r.avg_comments(), r.avg_upvotes()) {
                (Some(c), Some(u)) => format!(" · 💬 {c:.1} ▲ {u:.1} per post"),
                _ => {
                    any_unmeasured = true;
                    String::new()
                }
            };
            out.push_str(&format!(
                "  #{} · {} now · {} in {}d{}\n",
                r.tag, r.recent, r.total, history_days, eng
            ));
        }
        if a.untagged_recent > 0 {
            out.push_str(&format!("  (untagged · {} now)\n", a.untagged_recent));
        }
    }
    if any_unmeasured {
        out.push_str("  engagement shows only where the platform reports it (Moltbook today)\n");
    }
    out
}

/// Moltbook first, then X, Instagram, Facebook, LinkedIn, then everything else
/// alphabetically by platform and account.
pub fn display_rank(platform: &str) -> usize {
    ["moltbook", "x", "instagram", "facebook", "linkedin"]
        .iter()
        .position(|p| *p == platform)
        .unwrap_or(usize::MAX)
}

pub fn sort_accounts(accounts: &mut [AccountDigest]) {
    accounts.sort_by(|a, b| {
        display_rank(&a.platform)
            .cmp(&display_rank(&b.platform))
            .then_with(|| a.platform.cmp(&b.platform))
            .then_with(|| a.account_id.cmp(&b.account_id))
    });
}

fn platform_emoji(platform: &str) -> &'static str {
    match platform {
        "x" | "twitter" => "🐦",
        "facebook" => "📘",
        "instagram" => "📸",
        "linkedin" => "💼",
        "threads" => "🧵",
        "moltbook" => "🦞",
        "tiktok" => "🎵",
        "youtube" => "▶️",
        "telegram" => "✈️",
        _ => "🌐",
    }
}

/// One request the fabric sent, for counting against a quota.
#[derive(Debug, Clone)]
pub struct AttemptStamp {
    pub account_id: String,
    pub platform: String,
    pub provider: String,
    pub at: DateTime<Utc>,
}

/// A quota and how much of it is spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitUsage {
    pub label: String,
    /// The account (per-account rules) or the provider/platform scope.
    pub scope: String,
    pub used: u32,
    pub limit: u32,
    pub window_hours: u32,
}

impl LimitUsage {
    pub fn left(&self) -> u32 {
        self.limit.saturating_sub(self.used)
    }
}

/// Count `attempts` inside each rule's window. A per-account rule gives one
/// entry per account that has used the provider or platform, plus one for each
/// of `all_accounts` that matches so an unused allowance still shows in full.
pub fn limit_usage(
    rules: &[t3rnel_types::social::SocialLimitRule],
    attempts: &[AttemptStamp],
    all_accounts: &[(String, String)],
    now: DateTime<Utc>,
) -> Vec<LimitUsage> {
    let mut out = Vec::new();
    for r in rules {
        let from = now - Duration::hours(r.window_hours as i64);
        let matching = |provider: &str, platform: &str| {
            (r.provider.is_empty() || r.provider == provider)
                && (r.platform.is_empty() || r.platform == platform)
        };
        let inside = |a: &&AttemptStamp| a.at >= from && matching(&a.provider, &a.platform);
        if r.per_account {
            let mut ids: Vec<&String> = attempts.iter().filter(inside).map(|a| &a.account_id).collect();
            for (id, platform) in all_accounts {
                // An account only appears when the rule can apply to it.
                if r.platform.is_empty() || r.platform == *platform {
                    ids.push(id);
                }
            }
            ids.sort();
            ids.dedup();
            for id in ids {
                let used = attempts.iter().filter(inside).filter(|a| &a.account_id == id).count() as u32;
                // A provider-only rule is shown for accounts that used it.
                if used == 0 && !r.provider.is_empty() {
                    continue;
                }
                out.push(LimitUsage {
                    label: r.label.clone(),
                    scope: id.clone(),
                    used,
                    limit: r.limit,
                    window_hours: r.window_hours,
                });
            }
        } else {
            out.push(LimitUsage {
                label: r.label.clone(),
                scope: String::new(),
                used: attempts.iter().filter(inside).count() as u32,
                limit: r.limit,
                window_hours: r.window_hours,
            });
        }
    }
    out
}

fn window_label(hours: u32) -> String {
    match hours {
        24 => "today".to_string(),
        h if h % 24 == 0 && h >= 48 => format!("in {} days", h / 24),
        h => format!("in {h}h"),
    }
}

/// The "API limits" block of the Slack digest. Empty when nothing is tracked.
pub fn render_limits(limits: &[LimitUsage]) -> String {
    if limits.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n🔌 *API limits*\n");
    for l in limits {
        let scope = if l.scope.is_empty() { String::new() } else { format!(" · {}", l.scope) };
        let icon = if l.left() == 0 {
            "🛑"
        } else if l.left() * 5 <= l.limit {
            "🟠"
        } else {
            "🟢"
        };
        out.push_str(&format!(
            "  {icon} {}{scope}: {}/{} used {}, {} left\n",
            l.label,
            l.used,
            l.limit,
            window_label(l.window_hours),
            l.left()
        ));
    }
    out
}

/// Put the limits block before the sentinel/stall footer so a stall warning
/// stays the last thing in the message.
/// Add `tags` (the rendered source-tag block) before the API-limits block, or at
/// the end when there is none. Empty `tags` changes nothing.
pub fn insert_tags(body: String, tags: &str) -> String {
    if tags.is_empty() {
        return body;
    }
    let at = ["\n🔌", "\n🛡 Sentinel blocked", "\n⚠ No posts"]
        .iter()
        .filter_map(|m| body.find(m))
        .min();
    match at {
        Some(i) => format!("{}\n{}{}", &body[..i], tags, &body[i..]),
        None => format!("{}\n{}", body.trim_end(), tags),
    }
}

/// The accounts stopped because a platform may block them, at the very top of a
/// digest where it cannot be missed. Empty when none is stopped.
pub fn render_halts(halts: &[(String, String, Option<DateTime<Utc>>)]) -> String {
    if halts.is_empty() {
        return String::new();
    }
    let mut out = String::from("⛔ *Stopped accounts* (no posts, replies or likes until cleared)\n");
    for (id, reason, until) in halts {
        let why: String = reason.chars().take(140).collect();
        match until {
            Some(u) => out.push_str(&format!("  {id}: {why} · resumes {}\n", u.format("%d %b %H:%M UTC"))),
            None => out.push_str(&format!("  {id}: {why} · needs you: POST /api/social/accounts/{id}/resume\n")),
        }
    }
    out.push('\n');
    out
}

pub fn insert_limits(body: String, limits: &str) -> String {
    if limits.is_empty() {
        return body;
    }
    let at = ["\n🛡 Sentinel blocked", "\n⚠ No posts"]
        .iter()
        .filter_map(|m| body.find(m))
        .min();
    match at {
        Some(i) => format!("{}{}{}", &body[..i], limits, &body[i..]),
        None => format!("{body}{limits}"),
    }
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
    /// Comments others left on our posts inside the digest window, summed
    /// from the provider's per-post counts. `None` when the provider does
    /// not report per-post engagement — unknown is not zero.
    pub comments_on_ours: Option<u64>,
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
    last_sent.is_none_or(|t| now - t >= Duration::hours(period_hours.max(1) as i64))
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
        ("comments made", s.comments, p.comments),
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

/// How many posts the period holds for this account. The fabric's own records
/// are exact for accounts it publishes for. An account another plugin drives
/// (Moltbook) leaves no fabric record, so the platform's post counter movement
/// since the last digest is the count; with no baseline yet it is unknown.
pub fn posted_count(a: &AccountDigest) -> Option<usize> {
    if a.counts.published > 0 {
        return Some(a.counts.published);
    }
    match (&a.stats, &a.previous) {
        (Some(s), Some(p)) => match (s.posts, p.posts) {
            (Some(n), Some(b)) => Some((n - b).max(0) as usize),
            _ => Some(0),
        },
        (Some(s), None) if s.posts.is_some() => None,
        _ => Some(0),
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
    let mut sorted = accounts.to_vec();
    sort_accounts(&mut sorted);
    let accounts = &sorted[..];
    let mut out = format!(
        "📊 Social digest: last {}h, as of {}\n",
        h.period_hours,
        local_label(h.now, h.offset)
    );
    let mut stalled = Vec::new();
    for a in accounts {
        let c = &a.counts;
        out.push_str(&format!(
            "\n{} *{}* ({})\n",
            platform_emoji(&a.platform),
            a.account_id,
            a.platform
        ));
        let posted = match posted_count(a) {
            Some(n) => n.to_string(),
            None => "posted: first digest, no baseline yet".to_string(),
        };
        let mut line = if posted_count(a).is_some() {
            format!("  ✅ {posted} posted")
        } else {
            format!("  ✅ {posted}")
        };
        if c.failed > 0 {
            line.push_str(&format!(", ❌ {} failed", c.failed));
        }
        if c.sentinel_refused > 0 {
            line.push_str(&format!(" ({} refused by the sentinel)", c.sentinel_refused));
        }
        if c.unconfirmed > 0 {
            line.push_str(&format!(", ❓ {} unconfirmed", c.unconfirmed));
        }
        out.push_str(&line);
        out.push('\n');
        out.push_str(&format!("  📈 {}\n", stat_line(a)));
        // Comments split both ways: `comments made` in the stats line is what
        // we posted on other people's threads; this is what came back to ours.
        if let Some(n) = a.comments_on_ours {
            out.push_str(&format!("  💬 comments on our posts: {n}\n"));
        }
        // An account another plugin drives has no fabric record of its recent posts,
        // so a "last post" from its old records would read as stale next to a
        // counter that just moved.
        let counter_only = c.published == 0 && posted_count(a).is_some_and(|n| n > 0);
        if let (Some(t), false) = (c.last_post_at, counter_only) {
            out.push_str(&format!(
                "  🕒 last post {} {}\n",
                local_label(t, h.offset),
                c.last_post_url.clone().unwrap_or_default()
            ));
        }
        if full {
            let class = a.class_left.map_or("no cap".to_string(), |n| n.to_string());
            out.push_str(&format!(
                "  🎯 limits: {} left today, {} of its class{}\n",
                a.account_left,
                class,
                if a.paused { ", ⏸ PAUSED" } else { "" }
            ));
            if let Some(e) = &c.last_error {
                out.push_str(&format!("  ⚠️ last error: {}\n", e.chars().take(160).collect::<String>()));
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
            "\n🛡 Sentinel blocked: {total}{}\n",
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

    #[test]
    fn a_post_is_tagged_by_the_last_hashtag_only_when_it_is_one_of_ours() {
        assert_eq!(source_tag_of("Try it. #Claude #GitHub"), Some("GitHub"));
        assert_eq!(source_tag_of("Try it. #GitHub #Claude"), None, "a topic tag at the end is not a source");
        assert_eq!(source_tag_of("What do you think? #HackerNews"), Some("HackerNews"));
        assert_eq!(source_tag_of("#opinion"), Some("Opinion"), "case does not matter");
        assert_eq!(source_tag_of("no tags here"), None);
        assert_eq!(source_tag_of("ends with a link https://x.co/#GitHub"), None);
        assert_eq!(tag_name("HN"), Some("HackerNews"));
        assert_eq!(tag_name("ad"), Some("T3rnel"));
        assert_eq!(tag_name("zz"), None);
    }

    #[test]
    fn the_tally_counts_each_source_for_the_window_and_the_history_with_engagement_where_known() {
        let since = t("2026-12-05T10:00:00Z");
        let post = |tag: Option<&'static str>, at: &str, c: Option<u64>, u: Option<u64>| TaggedPost {
            tag,
            at: t(at),
            comments: c,
            upvotes: u,
        };
        let posts = vec![
            post(Some("Opinion"), "2026-12-05T11:00:00Z", Some(8), Some(4)),
            post(Some("Opinion"), "2026-12-01T11:00:00Z", Some(10), Some(2)),
            post(Some("GitHub"), "2026-12-05T11:30:00Z", Some(2), Some(1)),
            post(Some("HackerNews"), "2026-12-02T11:30:00Z", None, None),
            post(None, "2026-12-05T11:45:00Z", None, None),
        ];
        let (rows, untagged) = tag_rows(&posts, since);
        assert_eq!(untagged, 1);
        let op = rows.iter().find(|r| r.tag == "Opinion").unwrap();
        assert_eq!((op.recent, op.total, op.measured), (1, 2, 2));
        assert_eq!(op.avg_comments(), Some(9.0));
        let hn = rows.iter().find(|r| r.tag == "HackerNews").unwrap();
        assert_eq!((hn.recent, hn.total), (0, 1));
        assert_eq!(hn.avg_comments(), None, "unknown engagement is not zero");
        assert_eq!(rows[0].tag, "Opinion", "most-posted first");
    }

    #[test]
    fn the_block_prints_counts_and_only_claims_engagement_it_has() {
        let acct = |id: &str, platform: &str, rows: Vec<TagRow>| AccountTags {
            account_id: id.into(),
            platform: platform.into(),
            rows,
            untagged_recent: 0,
            engagement_note: None,
        };
        let with = TagRow { tag: "Opinion".into(), recent: 2, total: 40, comments: 80, upvotes: 40, measured: 10 };
        let without = TagRow { tag: "GitHub".into(), recent: 1, total: 5, ..TagRow::default() };
        let out = render_tags(
            &[acct("moltbook_main", "moltbook", vec![with]), acct("x_t3ratech", "x", vec![without]), acct("empty", "linkedin", vec![])],
            30,
        );
        assert!(out.contains("#Opinion · 2 now · 40 in 30d · 💬 8.0 ▲ 4.0 per post"), "{out}");
        assert!(out.contains("#GitHub · 1 now · 5 in 30d\n"), "no engagement figure for a provider that reports none: {out}");
        assert!(!out.contains("empty"), "an account with nothing tagged is left out");
        assert!(out.contains("engagement shows only where the platform reports it"), "{out}");
        assert_eq!(render_tags(&[], 30), "");
    }

    #[test]
    fn moltbook_posts_and_fabric_records_both_become_tagged_posts() {
        let v = json!({"posts": [
            {"text": "What breaks first? #Opinion", "created_at": "2026-12-05T11:00:00.000Z", "comments": 3, "upvotes": 2},
            {"text": "no tag", "created_at": "2026-12-05T12:00:00.000Z", "comments": 0, "upvotes": 0},
            {"text": "bad time", "created_at": "garbage", "comments": 1, "upvotes": 1}
        ]});
        let p = posts_from_recent(&v);
        assert_eq!(p.len(), 2, "a post with an unreadable time is skipped");
        assert_eq!(p[0].tag, Some("Opinion"));
        assert_eq!((p[0].comments, p[0].upvotes), (Some(3), Some(2)));
        assert_eq!(p[1].tag, None);

        let mut r = rec("x_t3ratech", DestinationState::Published, "2026-12-05T11:00:00Z", None, None);
        r.content_json = Some(json!({"text": "a post #GitHub", "settings": {"source_tag": "HN"}}));
        let mut r2 = rec("x_t3ratech", DestinationState::Published, "2026-12-05T12:00:00Z", None, None);
        r2.content_json = Some(json!({"text": "a post #StartupIdeas"}));
        let mut failed = rec("x_t3ratech", DestinationState::Failed, "2026-12-05T13:00:00Z", Some("e"), None);
        failed.content_json = Some(json!({"text": "x #GitHub"}));
        let posts = posts_from_records(&[r, r2, failed], "x_t3ratech");
        assert_eq!(posts.len(), 2, "only published posts count");
        assert_eq!(posts[0].tag, Some("HackerNews"), "the planner's code wins over the text");
        assert_eq!(posts[1].tag, Some("StartupIdeas"));
    }

    #[test]
    fn a_stopped_account_is_the_first_thing_the_digest_says() {
        assert_eq!(render_halts(&[]), "");
        let t = render_halts(&[
            ("x_t3ratech".into(), "buffer HTTP 429".into(), Some("2026-12-06T12:00:00Z".parse().unwrap())),
            ("linkedin_teratech".into(), "account restricted".into(), None),
        ]);
        assert!(t.starts_with("⛔ *Stopped accounts*"), "{t}");
        assert!(t.contains("x_t3ratech: buffer HTTP 429 · resumes 06 Dec 12:00 UTC"), "{t}");
        assert!(t.contains("linkedin_teratech: account restricted · needs you"), "{t}");
    }

    #[test]
    fn the_tag_block_sits_before_the_api_limits() {
        let body = "header\n\n🔌 *API limits*\n  x\n\n🛡 Sentinel blocked: 1\n".to_string();
        let out = insert_tags(body.clone(), "🏷 *Content by source*\n");
        assert!(out.find("🏷").unwrap() < out.find("🔌").unwrap(), "{out}");
        assert_eq!(insert_tags(body.clone(), ""), body);
    }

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
            comments_on_ours: None,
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
    fn comments_are_split_between_ours_made_and_ours_received() {
        let mut a = acct("moltbook_main", "moltbook");
        a.stats = Some(Stats { comments: Some(777), ..Default::default() });
        a.comments_on_ours = Some(54);
        let text = render_whatsapp(&[a.clone()], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(text.contains("comments made 777"), "{text}");
        assert!(text.contains("💬 comments on our posts: 54"), "{text}");
        // No per-post engagement reported: the received side stays absent,
        // never a false zero.
        a.comments_on_ours = None;
        let text = render_whatsapp(&[a], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(!text.contains("comments on our posts"), "{text}");
    }

    #[test]
    fn a_platform_driven_account_shows_its_counter_movement_as_posted_not_zero() {
        // Real digest: Moltbook showed "0 posted" next to "posts 401 (+2)".
        let mut a = acct("moltbook_main", "moltbook");
        a.stats = Some(Stats { posts: Some(401), ..Default::default() });
        a.previous = Some(Stats { posts: Some(399), ..Default::default() });
        assert_eq!(posted_count(&a), Some(2));
        let text = render_whatsapp(&[a.clone()], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(text.contains("2 posted") && !text.contains("0 posted"), "{text}");
        // The fabric's own record wins when there is one.
        a.counts.published = 5;
        assert_eq!(posted_count(&a), Some(5));
        // No baseline: unknown, never a false zero.
        let mut first = acct("moltbook_main", "moltbook");
        first.stats = Some(Stats { posts: Some(401), ..Default::default() });
        assert_eq!(posted_count(&first), None);
        let text = render_whatsapp(&[first], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(text.contains("no baseline yet") && !text.contains("0 posted"), "{text}");
    }

    #[test]
    fn a_counter_only_account_does_not_show_a_stale_last_post() {
        let mut a = acct("moltbook_main", "moltbook");
        a.stats = Some(Stats { posts: Some(411), ..Default::default() });
        a.previous = Some(Stats { posts: Some(410), ..Default::default() });
        a.counts.last_post_at = Some(t("2026-12-04T09:10:00Z"));
        a.counts.last_post_url = Some("https://example.com/old".into());
        let text = render_whatsapp(&[a.clone()], 2, t("2026-12-04T22:00:00Z"), 0, &None);
        assert!(text.contains("1 posted") && !text.contains("last post"), "{text}");
        // A fabric-driven account keeps its last post.
        a.stats = None;
        a.previous = None;
        let text = render_whatsapp(&[a], 2, t("2026-12-04T22:00:00Z"), 0, &None);
        assert!(text.contains("last post"), "{text}");
    }

    #[test]
    fn accounts_are_listed_moltbook_x_instagram_facebook_linkedin_then_the_rest() {
        let list = vec![
            acct("tg_main", "telegram"),
            acct("linkedin_teratech", "linkedin"),
            acct("facebook_teratech", "facebook"),
            acct("x_t3ratech", "x"),
            acct("threads_t3ratech", "threads"),
            acct("instagram_t3ratech", "instagram"),
            acct("moltbook_main", "moltbook"),
        ];
        let text = render_whatsapp(&list, 2, t("2026-12-04T10:00:00Z"), 0, &None);
        let pos = |id: &str| text.find(id).unwrap_or_else(|| panic!("{id} missing: {text}"));
        let order = ["moltbook_main", "x_t3ratech", "instagram_t3ratech", "facebook_teratech", "linkedin_teratech", "tg_main", "threads_t3ratech"];
        for w in order.windows(2) {
            assert!(pos(w[0]) < pos(w[1]), "{} must come before {}: {text}", w[0], w[1]);
        }
    }

    #[test]
    fn limits_count_attempts_in_the_window_per_provider_and_account() {
        use t3rnel_types::social::SocialLimitRule;
        let now = t("2026-12-04T10:00:00Z");
        let stamp = |acct: &str, provider: &str, at: &str| AttemptStamp {
            account_id: acct.into(),
            platform: "x".into(),
            provider: provider.into(),
            at: t(at),
        };
        let attempts = vec![
            stamp("x_a", "buffer", "2026-12-04T09:00:00Z"),
            stamp("x_a", "buffer", "2026-11-20T09:00:00Z"),
            stamp("x_a", "buffer", "2026-10-01T09:00:00Z"), // outside 30 days
            stamp("x_b", "zernio", "2026-12-04T09:00:00Z"),
        ];
        let rules = vec![
            SocialLimitRule { label: "Buffer".into(), provider: "buffer".into(), platform: String::new(), window_hours: 720, limit: 1000, per_account: true },
            SocialLimitRule { label: "X today".into(), provider: String::new(), platform: "x".into(), window_hours: 24, limit: 5, per_account: false },
        ];
        let accounts = vec![("x_a".to_string(), "x".to_string()), ("x_b".to_string(), "x".to_string())];
        let u = limit_usage(&rules, &attempts, &accounts, now);
        let buffer: Vec<_> = u.iter().filter(|l| l.label == "Buffer").collect();
        assert_eq!(buffer.len(), 1, "x_b never used Buffer so shows no Buffer line: {u:?}");
        assert_eq!((buffer[0].scope.as_str(), buffer[0].used, buffer[0].left()), ("x_a", 2, 998));
        let x = u.iter().find(|l| l.label == "X today").unwrap();
        assert_eq!((x.used, x.left()), (2, 3), "both accounts count against the platform's day");
        let text = render_limits(&u);
        assert!(text.contains("Buffer · x_a: 2/1000 used in 30 days, 998 left"), "{text}");
        assert!(text.contains("X today: 2/5 used today, 3 left"), "{text}");
        assert!(render_limits(&[]).is_empty());
    }

    #[test]
    fn limits_go_above_the_footer_so_a_stall_warning_stays_last() {
        let body = "head\n\n🛡 Sentinel blocked: 1\n\n⚠ No posts in the last 2h: a\n".to_string();
        let out = insert_limits(body, "\n🔌 *API limits*\n  x\n");
        let (l, s) = (out.find("API limits").unwrap(), out.find("Sentinel").unwrap());
        assert!(l < s && out.trim_end().ends_with("a"), "{out}");
        assert_eq!(insert_limits("b".into(), ""), "b");
    }

    #[test]
    fn an_exhausted_quota_is_marked_and_whatsapp_never_gets_the_limits() {
        let l = LimitUsage { label: "Upload-Post uploads".into(), scope: String::new(), used: 10, limit: 10, window_hours: 720 };
        assert!(render_limits(&[l]).contains("🛑 Upload-Post uploads: 10/10"));
        let wa = render_whatsapp(&[acct("a", "x")], 2, t("2026-12-04T10:00:00Z"), 0, &None);
        assert!(!wa.contains("API limits"));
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
        assert!(sl.contains("limits: 5 left today, 3 of its class, ⏸ PAUSED"), "{sl}");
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
        let mut s = DigestState { last_sent: Some(t("2026-12-04T10:00:00Z")), ..Default::default() };
        s.stats.insert("a".into(), Stats { posts: Some(7), ..Default::default() });
        s.save(&p).unwrap();
        assert_eq!(DigestState::load(&p).unwrap().stats["a"].posts, Some(7));
        std::fs::write(&p, "{not json").unwrap();
        assert!(DigestState::load(&p).is_err(), "a corrupt state file must not silently resend history");
    }
}

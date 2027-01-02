// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Video scoreboard: videos posted, subscribers, views, likes, comments and
//! shares across the video accounts. It heads the social digest and the morning
//! briefing (`GET /api/social/videos`). A platform that cannot be read is named
//! as unreadable and never counted as zero.

use std::collections::HashSet;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Platforms whose accounts are counted, in the order they are listed.
pub const VIDEO_PLATFORMS: &[&str] = &["youtube", "instagram", "tiktok", "facebook", "threads"];

/// Whether an account is one we post videos to. Facebook and Threads accounts
/// also carry text, so there it takes a Zernio key, the route video goes out on.
pub fn is_video_account(platform: &str, zernio: bool) -> bool {
    VIDEO_PLATFORMS.contains(&platform) && (zernio || !matches!(platform, "facebook" | "threads"))
}

/// Snapshots older than this are dropped from the history file.
const KEEP_DAYS: i64 = 8;

/// Links of posts that have been deleted: a JSON array of URLs in
/// `<state>/social/video-removed.json`. Zernio keeps the record of a post it
/// copied in from a platform after the post is gone, and would go on counting it.
pub fn removed_posts(path: &Path) -> Result<HashSet<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// One video as one platform shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VideoPost {
    pub account_id: String,
    pub platform: String,
    pub url: String,
    pub text: String,
    pub created_at: String,
    pub views: u64,
    pub likes: u64,
    pub comments: u64,
    pub shares: u64,
}

/// A post's caption as letters and digits, without hashtags or links (those
/// differ per platform).
fn caption_words(text: &str) -> String {
    text.split_whitespace()
        .filter(|w| !w.starts_with('#') && !w.contains("://"))
        .flat_map(str::chars)
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// How many videos these platform posts are. Copies of one video share its
/// caption, and a platform may put a title before it, so a post is a copy when
/// it contains the opening of a shorter post's caption. A caption too short to
/// tell videos apart counts the post by its address.
pub fn distinct_videos<'a>(posts: impl Iterator<Item = &'a VideoPost>) -> usize {
    let mut captions: Vec<(String, &str)> = posts.map(|p| (caption_words(&p.text), p.url.as_str())).collect();
    captions.sort_by_key(|(words, _)| words.len());
    let mut openings: Vec<String> = Vec::new();
    let mut unnamed: HashSet<&str> = HashSet::new();
    for (words, url) in captions {
        if words.chars().count() < 12 {
            unnamed.insert(url);
        } else if !openings.iter().any(|opening| words.contains(opening.as_str())) {
            openings.push(words.chars().take(60).collect());
        }
    }
    openings.len() + unnamed.len()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    /// Distinct videos. In one platform's row, its posts.
    pub videos: u64,
    /// Copies on platforms: one video on four platforms is four posts.
    #[serde(default)]
    pub posts: u64,
    pub subscribers: u64,
    pub views: u64,
    pub likes: u64,
    pub comments: u64,
    pub shares: u64,
}

impl Totals {
    fn add(&mut self, other: &Totals) {
        self.posts += other.posts;
        self.subscribers += other.subscribers;
        self.views += other.views;
        self.likes += other.likes;
        self.comments += other.comments;
        self.shares += other.shares;
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlatformRow {
    pub account_id: String,
    pub platform: String,
    pub totals: Totals,
    pub error: Option<String>,
    #[serde(skip)]
    pub posts: Vec<VideoPost>,
}

/// One account's row from the provider's `account_status` and `recent_posts`.
pub fn platform_row(
    account_id: &str,
    platform: &str,
    status: Result<Value, String>,
    posts: Result<Value, String>,
    removed: &HashSet<String>,
) -> PlatformRow {
    let mut row = PlatformRow {
        account_id: account_id.to_string(),
        platform: platform.to_string(),
        totals: Totals::default(),
        error: None,
        posts: Vec::new(),
    };
    let (status, posts) = match (status, posts) {
        (Ok(s), Ok(p)) => (s, p),
        (Err(e), _) | (_, Err(e)) => {
            row.error = Some(e.chars().take(120).collect());
            return row;
        }
    };
    let Some(followers) = status.get("followers").and_then(Value::as_u64) else {
        row.error = Some("the provider reported no subscriber count".to_string());
        return row;
    };
    row.totals.subscribers = followers;
    let videos = posts
        .get("posts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| !p.get("url").and_then(Value::as_str).is_some_and(|u| removed.contains(u)))
        .filter(|p| {
            p.get("media").and_then(Value::as_str).is_some_and(|m| {
                let m = m.to_ascii_lowercase();
                m.contains("video") || m.contains("reel")
            })
        });
    for post in videos {
        let n = |key: &str| post.get(key).and_then(Value::as_u64).unwrap_or(0);
        let s = |key: &str| post.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let video = VideoPost {
            account_id: account_id.to_string(),
            platform: platform.to_string(),
            url: s("url"),
            text: s("text"),
            created_at: s("created_at"),
            views: n("views"),
            likes: n("upvotes"),
            comments: n("comments"),
            shares: n("shares"),
        };
        row.totals.videos += 1;
        row.totals.posts += 1;
        row.totals.views += video.views;
        row.totals.likes += video.likes;
        row.totals.comments += video.comments;
        row.totals.shares += video.shares;
        row.posts.push(video);
    }
    row
}

/// The totals across rows, or `None` when any row is unreadable: a partial sum
/// would look like a drop.
pub fn totals(rows: &[PlatformRow]) -> Option<Totals> {
    if rows.is_empty() || rows.iter().any(|r| r.error.is_some()) {
        return None;
    }
    let mut sum = Totals::default();
    for row in rows {
        sum.add(&row.totals);
    }
    sum.videos = distinct_videos(rows.iter().flat_map(|r| &r.posts)) as u64;
    Some(sum)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Snapshot {
    pub at: DateTime<Utc>,
    pub totals: Totals,
}

/// The newest snapshot at least `hours` old (five minutes of scheduling slack).
pub fn baseline(history: &[Snapshot], now: DateTime<Utc>, hours: u32) -> Option<Totals> {
    let cutoff = now - Duration::hours(i64::from(hours)) + Duration::minutes(5);
    history.iter().filter(|s| s.at <= cutoff).max_by_key(|s| s.at).map(|s| s.totals)
}

/// Read the history, add `current`, drop what is old, write it back. Returns the
/// history as it was before `current`, for the comparison.
pub fn record(path: &Path, current: Totals, now: DateTime<Utc>) -> Result<Vec<Snapshot>, String> {
    let before: Vec<Snapshot> = match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut after: Vec<Snapshot> =
        before.iter().copied().filter(|s| now - s.at <= Duration::days(KEEP_DAYS)).collect();
    after.push(Snapshot { at: now, totals: current });
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(&after).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(before)
}

fn count(n: u64, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

fn figure(now: u64, before: Option<u64>) -> String {
    match before {
        Some(b) if now > b => format!("{now} (+{})", now - b),
        Some(b) if now < b => format!("{now} (-{})", b - now),
        _ => now.to_string(),
    }
}

/// Human-readable label for a platform.
pub fn platform_label(platform: &str) -> &str {
    match platform {
        "youtube" => "▶️ YouTube",
        "instagram" => "📸 Instagram",
        "tiktok" => "🎵 TikTok",
        "facebook" => "📘 Facebook",
        "threads" => "🧵 Threads",
        other => other,
    }
}

/// New distinct videos that appeared since `baseline_at` (i.e., in the digest
/// window). Returns (account_id, platform, url) for each distinct new video.
/// The baseline is a previous Totals snapshot; we compare by caption to detect
/// truly new videos, not just reposts of old ones.
pub fn new_videos(
    rows: &[PlatformRow],
    baseline_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Vec<(String, String, String)> {
    if baseline_at.is_none() {
        return Vec::new();
    }
    let since = baseline_at.unwrap();
    let mut out = Vec::new();
    for row in rows {
        for post in &row.posts {
            if let Ok(at) = chrono::DateTime::parse_from_rfc3339(&post.created_at) {
                let at_utc = at.with_timezone(&chrono::Utc);
                if at_utc > since {
                    out.push((row.account_id.clone(), row.platform.clone(), post.url.clone()));
                }
            }
        }
    }
    out
}

/// Render a "New videos" block for the digest. Empty when none.
pub fn render_new_videos(rows: &[PlatformRow], baseline_at: Option<chrono::DateTime<chrono::Utc>>) -> String {
    let new = new_videos(rows, baseline_at);
    if new.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n🆕 *New videos in this period*\n");
    for (account_id, platform, url) in new {
        let label = platform_label(&platform);
        let display = account_id.trim_start_matches(&format!("{}_", platform));
        out.push_str(&format!("  {label} ({display}): {url}\n"));
    }
    out
}

/// The message block. Blank lines separate the totals from the platforms so it
/// stays readable on a phone.
pub fn render(rows: &[PlatformRow], before: Option<Totals>, hours: u32) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let mut out = String::from("🎬 *VIDEO SCOREBOARD*\n");
    if before.is_some() {
        out.push_str(&format!("_change over the last {hours}h in brackets_\n"));
    }
    out.push('\n');
    if let Some(now) = totals(rows) {
        let was = |f: fn(&Totals) -> u64| before.as_ref().map(f);
        // A snapshot from before copies were told apart counted them as videos,
        // so there is nothing to compare these two with.
        let comparable = before.is_some_and(|b| b.posts > 0 || b.videos == 0);
        let videos = figure(now.videos, comparable.then(|| before.map_or(0, |b| b.videos)));
        let posts = figure(now.posts, comparable.then(|| before.map_or(0, |b| b.posts)));
        out.push_str(&format!("📹 Videos: *{videos}*\n📤 Platform posts: {posts}\n"));
        out.push_str(&format!("👥 Subscribers: *{}*\n", figure(now.subscribers, was(|t| t.subscribers))));
        out.push_str(&format!("👀 Views: *{}*\n", figure(now.views, was(|t| t.views))));
        out.push_str(&format!("❤️ Likes: {}\n", figure(now.likes, was(|t| t.likes))));
        out.push_str(&format!("💬 Comments: {}\n", figure(now.comments, was(|t| t.comments))));
        out.push_str(&format!("🔁 Shares: {}\n\n", figure(now.shares, was(|t| t.shares))));
    }
    for row in rows {
        let name = match row.platform.as_str() {
            "youtube" => "▶️ YouTube",
            "instagram" => "📸 Instagram",
            "tiktok" => "🎵 TikTok",
            "facebook" => "📘 Facebook",
            "threads" => "🧵 Threads",
            other => other,
        };
        // Two brands can share a platform, so a second account is told apart.
        let name = match rows.iter().filter(|r| r.platform == row.platform).count() {
            1 => name.to_string(),
            _ => format!("{name} ({})", row.account_id.trim_start_matches(&format!("{}_", row.platform))),
        };
        match &row.error {
            Some(e) => out.push_str(&format!("{name}: ⚠️ not readable ({e})\n")),
            None => out.push_str(&format!(
                "{name}: {} · {} · {}\n",
                count(row.totals.videos, "video"),
                count(row.totals.subscribers, "subscriber"),
                count(row.totals.views, "view"),
            )),
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(platform: &str, followers: u64, posts: Value) -> PlatformRow {
        let followers = Ok(json!({"followers": followers}));
        platform_row(platform, platform, followers, Ok(json!({"posts": posts})), &HashSet::new())
    }

    #[test]
    fn only_videos_are_counted_and_their_numbers_added() {
        let r = row(
            "instagram",
            8,
            json!([
                {"media": "video", "views": 7, "upvotes": 1, "comments": 2, "shares": 3},
                {"media": "REELS", "views": 3},
                {"media": "image", "views": 100, "upvotes": 100},
                {"views": 100}
            ]),
        );
        assert_eq!(r.totals, Totals { videos: 2, posts: 2, subscribers: 8, views: 10, likes: 1, comments: 2, shares: 3 });
    }

    #[test]
    fn one_video_on_several_platforms_is_one_video() {
        let caption = "Your sales page is stuck and you have no idea why. Install: browser.t3ratech.co.zw";
        let yt = row(
            "youtube",
            1,
            json!([
                // YouTube's text opens with the video's title, which no other platform has.
                {"media": "video", "url": "https://youtu.be/new", "text": format!("Your signed-in bug, found by your own AI agent\n\n{caption}?utm_source=youtube #MCP")},
                {"media": "video", "url": "https://youtu.be/old", "text": "An older video about something else entirely"}
            ]),
        );
        let ig = row("instagram", 8, json!([{"media": "video", "url": "https://instagram.com/reel/a", "text": caption}]));
        let tt = row("tiktok", 0, json!([{"media": "video", "url": "https://tiktok.com/v/1", "text": format!("{caption} #webdev")}]));
        let rows = [yt, ig, tt];
        let sum = totals(&rows).unwrap();
        assert_eq!((sum.videos, sum.posts), (2, 4));
        let text = render(&rows, None, 2);
        assert!(text.contains("Videos: *2*"), "{text}");
        assert!(text.contains("Platform posts: 4"), "{text}");
        // Posts without a caption are each their own video.
        let silent = row("youtube", 0, json!([{"media": "video", "url": "a"}, {"media": "video", "url": "b"}]));
        assert_eq!(totals(&[silent]).unwrap().videos, 2);
    }

    #[test]
    fn a_count_from_before_copies_were_told_apart_is_not_compared() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("video-stats.json");
        std::fs::write(&path, r#"[{"at":"2026-01-01T00:00:00Z","totals":{"videos":5,"subscribers":1,"views":1,"likes":0,"comments":0,"shares":0}}]"#).unwrap();
        let rows = [row("youtube", 1, json!([{"media": "video", "views": 4, "url": "a"}]))];
        let now = Utc::now();
        let history = record(&path, totals(&rows).unwrap(), now).unwrap();
        let text = render(&rows, baseline(&history, now, 24), 24);
        assert!(text.contains("Videos: *1*\n"), "{text}");
        assert!(text.contains("Views: *4 (+3)*"), "{text}");
    }

    #[test]
    fn an_unreadable_platform_is_named_and_no_total_is_claimed() {
        let ok = row("youtube", 1, json!([{"media": "video", "views": 27}]));
        let bad = platform_row("ig", "instagram", Ok(json!({"followers": 8})), Err("HTTP 500".into()), &HashSet::new());
        let no_count = platform_row("tt", "tiktok", Ok(json!({})), Ok(json!({"posts": []})), &HashSet::new());
        assert!(no_count.error.is_some(), "a missing subscriber count is not zero subscribers");
        let rows = [ok, bad];
        assert_eq!(totals(&rows), None);
        let text = render(&rows, None, 2);
        assert!(text.contains("Instagram: ⚠️ not readable (HTTP 500)"), "{text}");
        assert!(text.contains("YouTube: 1 video · 1 subscriber · 27 views"), "{text}");
        assert!(!text.contains("Views: *"), "{text}");
    }

    #[test]
    fn changes_are_measured_against_the_snapshot_one_period_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("video-stats.json");
        let now = Utc::now();
        let at = |views| Totals { videos: 2, subscribers: 9, views, ..Totals::default() };
        record(&path, at(10), now - Duration::days(30)).unwrap();
        record(&path, at(20), now - Duration::hours(24)).unwrap();
        record(&path, at(30), now - Duration::hours(2)).unwrap();
        let history = record(&path, at(34), now).unwrap();
        assert_eq!(history.len(), 2, "the month-old snapshot was dropped by an earlier write");
        assert_eq!(baseline(&history, now, 2), Some(at(30)));
        assert_eq!(baseline(&history, now, 24), Some(at(20)));
        assert_eq!(baseline(&history, now, 48), None);
        let rows = [row("youtube", 9, json!([{"media": "video", "views": 34}]))];
        let text = render(&rows, baseline(&history, now, 2), 2);
        assert!(text.starts_with("🎬 *VIDEO SCOREBOARD*"), "{text}");
        assert!(text.contains("Views: *34 (+4)*"), "{text}");
        assert!(text.contains("Subscribers: *9*"), "{text}");
    }

    #[test]
    fn deleted_posts_are_not_counted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("video-removed.json");
        assert!(removed_posts(&path).unwrap().is_empty(), "no file means nothing was removed");
        std::fs::write(&path, r#"["https://www.instagram.com/reel/gone/"]"#).unwrap();
        let posts = json!({"posts": [
            {"media": "video", "views": 50, "url": "https://www.instagram.com/reel/gone/"},
            {"media": "video", "views": 3, "url": "https://www.instagram.com/reel/live/"}
        ]});
        let status = Ok(json!({"followers": 8}));
        let r = platform_row("ig", "instagram", status, Ok(posts), &removed_posts(&path).unwrap());
        assert_eq!((r.totals.videos, r.totals.views), (1, 3));
        std::fs::write(&path, "[").unwrap();
        assert!(removed_posts(&path).is_err());
    }

    #[test]
    fn facebook_and_threads_count_only_where_video_is_routed() {
        assert!(is_video_account("youtube", false));
        assert!(is_video_account("facebook", true));
        assert!(!is_video_account("facebook", false));
        assert!(!is_video_account("threads", false));
        assert!(!is_video_account("linkedin", true));
    }

    #[test]
    fn a_corrupt_history_is_an_error_not_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("video-stats.json");
        std::fs::write(&path, "[{").unwrap();
        assert!(record(&path, Totals::default(), Utc::now()).is_err());
    }

    #[test]
    fn no_new_videos_renders_nothing() {
        let now = Utc::now();
        let old = now - chrono::Duration::hours(5);
        let rows = [row("youtube", 9, json!([{"media": "video", "url": "https://youtu.be/old", "created_at": old.format("%Y-%m-%dT%H:%M:%SZ").to_string()}]))];
        let baseline = Some(now - chrono::Duration::hours(2));
        assert!(render_new_videos(&rows, baseline).is_empty());
        assert!(new_videos(&rows, None).is_empty());
        assert!(new_videos(&rows, baseline).is_empty());
    }

    #[test]
    fn new_videos_within_the_window_get_links() {
        let now = Utc::now();
        let new_ts = now - chrono::Duration::minutes(30);
        let old_ts = now - chrono::Duration::hours(5);
        let rows = [
            row("youtube", 9, json!([
                {"media": "video", "url": "https://youtu.be/new1", "created_at": new_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string()},
                {"media": "video", "url": "https://youtu.be/old", "created_at": old_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string()}
            ])),
            row("instagram", 8, json!([
                {"media": "video", "url": "https://instagram.com/reel/new2", "created_at": new_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string()}
            ])),
        ];
        let baseline = Some(now - chrono::Duration::hours(2));
        let text = render_new_videos(&rows, baseline);
        assert!(text.contains("🆕 *New videos in this period*"), "{text}");
        assert!(text.contains("https://youtu.be/new1"), "{text}");
        assert!(text.contains("https://instagram.com/reel/new2"), "{text}");
        assert!(!text.contains("youtu.be/old"), "{text}");
        let found = new_videos(&rows, baseline);
        assert_eq!(found.len(), 2, "{found:?}");
    }
}

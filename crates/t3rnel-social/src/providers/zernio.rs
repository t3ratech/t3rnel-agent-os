// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Zernio transport — the fabric's primary multi-platform provider.
//!
//! Ported from `scripts/zernio_publisher.py`: `GET /accounts` resolution,
//! `POST /posts` with `platforms[]`/`mediaItems[]`, `GET /posts/{id}` status,
//! `POST /media` multipart upload. Credential is `ZERNIO_API_KEY` (generic
//! name; which brand it speaks for is the account's `credential_ref`, not
//! the env var).
//!
//! Media sources: `url` passes through after net_guard validation;
//! `bytes`/`path` upload via `/media` and post the returned URL.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::{SocialError, SocialResult};
use crate::net_guard;
use crate::provider::{
    Credential, MediaItem, MediaSource, PendingProgress, PostContent, PostResult, PostStatus,
    PublishOutcome, SocialProvider,
};
use crate::types::{ActKind, ReadKind, SocialAccount};

const DEFAULT_BASE: &str = "https://zernio.com/api/v1";

/// Platforms Zernio can publish to. Route config decides preference; this
/// list only says what the transport is capable of.
pub const PLATFORMS: &[&str] = &[
    "x",
    "twitter",
    "linkedin",
    "facebook",
    "instagram",
    "threads",
    "youtube",
    "reddit",
    "pinterest",
    "tiktok",
    "bluesky",
    "mastodon",
];

/// Stops a paging loop that never ends; 3000 posts a year per account.
const MAX_ANALYTICS_PAGES: u64 = 30;

/// Platforms that cannot publish text alone.
const MEDIA_REQUIRED: &[&str] = &["instagram", "pinterest", "tiktok"];
/// Platforms needing a title of their own.
const NEEDS_TITLE: &[&str] = &["youtube", "reddit"];
/// Platforms needing a destination community.
const NEEDS_SUBREDDIT: &[&str] = &["reddit"];

pub struct ZernioProvider {
    pub(super) client: reqwest::Client,
}

impl ZernioProvider {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    pub(super) fn base(credential: &Credential) -> String {
        credential
            .field("base_url")
            .unwrap_or(DEFAULT_BASE)
            .trim_end_matches('/')
            .to_string()
    }

    pub(super) fn auth(credential: &Credential) -> SocialResult<reqwest::header::HeaderValue> {
        let value = format!("Bearer {}", credential.secret.as_str());
        reqwest::header::HeaderValue::from_str(&value).map_err(|e| {
            SocialError::InvalidConfig(format!("zernio key is not a valid header: {e}"))
        })
    }

    /// Resolve the Zernio account id for (platform, account label).
    ///
    /// `credential.field("account_id")` wins (explicit config). Otherwise the
    /// account is looked up by platform + optional label/username match so a
    /// reconnected account keeps working without an edit.
    pub(super) async fn resolve_account_id(
        &self,
        credential: &Credential,
        account: &SocialAccount,
    ) -> SocialResult<String> {
        if let Some(id) = credential.field("account_id") {
            return Ok(id.to_string());
        }
        let base = Self::base(credential);
        let response = self
            .client
            .get(format!("{base}/accounts"))
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
            .send()
            .await?;
        let body: Value = response.json().await?;
        let accounts = body
            .get("accounts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        // Prefer an exact label/username match, then any active platform match.
        let mut fallback: Option<String> = None;
        for entry in &accounts {
            if entry.get("platform").and_then(Value::as_str) != Some(account.platform.as_str()) {
                continue;
            }
            if entry.get("isActive") != Some(&Value::Bool(true)) {
                continue;
            }
            let id = entry.get("_id").and_then(Value::as_str).unwrap_or_default();
            if id.is_empty() {
                continue;
            }
            let username = entry
                .pointer("/metadata/profileData/username")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let display = entry
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(label) = &account.label {
                if label == username || label == display {
                    return Ok(id.to_string());
                }
            }
            if fallback.is_none() {
                fallback = Some(id.to_string());
            }
        }
        fallback.ok_or_else(|| {
            SocialError::AuthFailed(format!(
                "no active {} account on this Zernio key",
                account.platform
            ))
        })
    }

    /// Upload local/bytes media to Zernio, returning the hosted URL.
    async fn upload_media(&self, credential: &Credential, item: &MediaItem) -> SocialResult<String> {
        let (bytes, filename, mime) = match &item.source {
            MediaSource::Bytes { data: b64 } => {
                use base64::Engine;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| SocialError::InvalidMedia(format!("bad base64 media: {e}")))?;
                let mime = item.mime.clone().unwrap_or_else(|| "application/octet-stream".into());
                // Platforms tell a picture from a video by the name in the link too.
                let extension = match mime.as_str() {
                    "image/jpeg" => "jpg",
                    "image/png" => "png",
                    "video/mp4" => "mp4",
                    _ => "bin",
                };
                (bytes, format!("media-{}.{extension}", uuid::Uuid::new_v4()), mime)
            }
            MediaSource::Path { path } => {
                let bytes = tokio::fs::read(path).await.map_err(|e| {
                    SocialError::InvalidMedia(format!("cannot read {path}: {e}"))
                })?;
                let name = std::path::Path::new(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "media".into());
                let mime = item
                    .mime
                    .clone()
                    .unwrap_or_else(|| "application/octet-stream".into());
                (bytes, name, mime)
            }
            MediaSource::Url { .. } => {
                return Err(SocialError::InvalidMedia(
                    "url media does not need upload".into(),
                ))
            }
        };

        // `POST /media` refuses anything over a few MB (HTTP 413), so every
        // file goes to storage through a presigned URL (up to 5 GB).
        let base = Self::base(credential);
        let response = self
            .client
            .post(format!("{base}/media/presign"))
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
            .json(&json!({"filename": filename, "contentType": mime, "size": bytes.len()}))
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        let link = |key: &str| body.get(key).and_then(Value::as_str).filter(|u| !u.is_empty());
        let (Some(upload_url), Some(public_url)) = (link("uploadUrl"), link("publicUrl")) else {
            return Err(SocialError::PlatformError(format!(
                "zernio media presign HTTP {status}: no upload link: {}",
                body.get("error").and_then(Value::as_str).unwrap_or("unknown error")
            )));
        };
        // The link carries its own signature; the API key is not sent with it.
        let stored = self
            .client
            .put(upload_url)
            .header(reqwest::header::CONTENT_TYPE, mime.as_str())
            .body(bytes)
            .send()
            .await?;
        if !stored.status().is_success() {
            return Err(SocialError::PlatformError(format!(
                "zernio media upload HTTP {}",
                stored.status()
            )));
        }
        Ok(public_url.to_string())
    }

    /// Turn a MediaItem into the `mediaItems[]` entry Zernio expects.
    async fn media_entry(&self, credential: &Credential, item: &MediaItem) -> SocialResult<Value> {
        let kind = item
            .mime
            .as_deref()
            .map(|m| {
                if m.starts_with("video") {
                    "video"
                } else {
                    "image"
                }
            })
            .unwrap_or("image");
        let url = match &item.source {
            MediaSource::Url { url: raw } => {
                // net_guard before the URL is handed to Zernio: it will fetch
                // this, so it must be publicly routable.
                net_guard::guard_url(raw)?;
                raw.clone()
            }
            _ => self.upload_media(credential, item).await?,
        };
        Ok(json!({"type": kind, "url": url}))
    }

    fn platform_entry(
        &self,
        account: &SocialAccount,
        account_id: &str,
        content: &PostContent,
    ) -> SocialResult<Value> {
        let platform = account.platform.as_str();
        let mut entry = json!({
            "platform": platform,
            "accountId": account_id,
        });
        let mut specific = serde_json::Map::new();
        if NEEDS_TITLE.contains(&platform) {
            specific.insert(
                "title".into(),
                content
                    .settings
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Untitled")
                    .into(),
            );
        }
        if NEEDS_SUBREDDIT.contains(&platform) {
            let subreddit = content
                .settings
                .get("subreddit")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if subreddit.is_empty() {
                return Err(SocialError::InvalidConfig(format!(
                    "{platform} posts need settings.subreddit"
                )));
            }
            specific.insert("subreddit".into(), subreddit.into());
        }
        // Video / Reel platform-specific fields (replaces standalone Postiz).
        if matches!(platform, "instagram" | "facebook") {
            if let Some(share) = content.settings.get("share_to_feed").and_then(Value::as_bool) {
                specific.insert("shareToFeed".into(), Value::Bool(share));
            }
            // Only the values Zernio defines: a plain video is already a Reel on
            // Instagram, and a Facebook Page needs `reel` to get one.
            let allowed: &[&str] = if platform == "facebook" { &["reel", "story"] } else { &["story"] };
            if let Some(content_type) = content
                .settings
                .get("content_type")
                .and_then(Value::as_str)
                .filter(|t| allowed.contains(t))
            {
                specific.insert("contentType".into(), Value::String(content_type.to_string()));
            }
        }
        if platform == "youtube" {
            if let Some(synth) = content
                .settings
                .get("contains_synthetic_media")
                .and_then(Value::as_bool)
            {
                specific.insert("containsSyntheticMedia".into(), Value::Bool(synth));
            }
            if let Some(privacy) = content.settings.get("visibility").and_then(Value::as_str) {
                specific.insert("visibility".into(), Value::String(privacy.to_string()));
            }
        }
        if platform == "threads" && synthetic_media(content) {
            specific.insert("isAiGenerated".into(), Value::Bool(true));
        }
        if let Some(thumb) = content.settings.get("thumbnail_url").and_then(Value::as_str) {
            net_guard::guard_url(thumb)?;
            specific.insert("thumbnailUrl".into(), Value::String(thumb.to_string()));
        }
        if platform == "linkedin" {
            // One connection reaches every page its member administers, other companies'
            // included, and Zernio falls back to a default. The account must say which.
            let organization = account
                .credential_fields
                .get("organization_urn")
                .map(String::as_str)
                .filter(|urn| {
                    urn.strip_prefix("urn:li:organization:")
                        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
                })
                .ok_or_else(|| {
                    SocialError::InvalidConfig(format!(
                        "account '{}' needs credential_fields.organization_urn = \"urn:li:organization:<id>\"",
                        account.id
                    ))
                })?;
            specific.insert("organizationUrn".into(), organization.into());
        }
        if !specific.is_empty() {
            entry["platformSpecificData"] = Value::Object(specific);
        }
        Ok(entry)
    }

    fn extract_result(post: &Value) -> PostResult {
        let platforms = post.get("platforms").and_then(Value::as_array);
        let mut url = String::new();
        if let Some(entries) = platforms {
            for entry in entries {
                if let Some(u) = entry.get("platformPostUrl").and_then(Value::as_str) {
                    if !u.is_empty() {
                        url = u.to_string();
                        break;
                    }
                }
            }
        }
        PostResult {
            platform_post_id: post
                .get("_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            platform_url: url,
            metadata: post.clone(),
        }
    }
}

/// Whether the post must be labelled as AI-made.
fn synthetic_media(content: &PostContent) -> bool {
    ["is_aigc", "contains_synthetic_media"]
        .iter()
        .any(|key| content.settings.get(*key).and_then(Value::as_bool) == Some(true))
}

/// TikTok refuses a direct post without these. The consent fields state that
/// the sender has seen the video and asked for it to be posted.
fn tiktok_settings(content: &PostContent) -> Value {
    let private = content.settings.get("visibility").and_then(Value::as_str) == Some("private");
    json!({
        "privacyLevel": if private { "SELF_ONLY" } else { "PUBLIC_TO_EVERYONE" },
        "allowComment": true,
        "allowDuet": true,
        "allowStitch": true,
        "contentPreviewConfirmed": true,
        "expressConsentGiven": true,
        "videoMadeWithAi": synthetic_media(content),
    })
}

impl Default for ZernioProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SocialProvider for ZernioProvider {
    fn identifier(&self) -> &'static str {
        "zernio"
    }

    fn platforms(&self) -> &'static [&'static str] {
        PLATFORMS
    }

    fn credential_fields(&self) -> &'static [&'static str] {
        &["account_id", "base_url", "organization_urn"]
    }

    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome> {
        let platform = account.platform.as_str();
        if MEDIA_REQUIRED.contains(&platform) && content.media.is_empty() {
            return Err(SocialError::InvalidConfig(format!(
                "{platform} cannot publish without media"
            )));
        }

        let account_id = self.resolve_account_id(credential, account).await?;

        let mut media_items = Vec::with_capacity(content.media.len());
        for item in &content.media {
            // Nothing is posted yet, so a failure here is safe to retry.
            let entry = self.media_entry(credential, item).await;
            media_items.push(entry.map_err(|e| SocialError::NotSent(e.to_string()))?);
        }

        let mut body = json!({
            "content": content.text,
            "platforms": [self.platform_entry(account, &account_id, &content)?],
        });
        if !media_items.is_empty() {
            body["mediaItems"] = Value::Array(media_items);
        }
        if platform == "tiktok" {
            body["tiktokSettings"] = tiktok_settings(&content);
        }
        // Scheduled publishing (RFC-3339 timestamp) replaces Postiz scheduling.
        if let Some(scheduled) = content
            .settings
            .get("scheduled_for")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            body["scheduledFor"] = Value::String(scheduled.to_string());
            body["publishNow"] = Value::Bool(false);
        } else {
            // publishNow unless the caller asked for a draft/scheduled shape.
            let publish_now = content
                .settings
                .get("publish_now")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if publish_now {
                body["publishNow"] = Value::Bool(true);
            }
        }

        let base = Self::base(credential);
        let response = self
            .client
            .post(format!("{base}/posts"))
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        let payload: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let message = payload
                .get("error")
                .or_else(|| payload.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(SocialError::PlatformError(format!(
                "zernio POST /posts HTTP {status}: {message}"
            )));
        }

        let post = payload.get("post").cloned().unwrap_or(payload);
        let post_status = post.get("status").and_then(Value::as_str).unwrap_or("unknown");
        match post_status {
            "published" | "posted" | "live" => Ok(PublishOutcome::Published(Self::extract_result(&post))),
            "failed" | "error" => Err(SocialError::PlatformError(format!(
                "zernio post failed: {}",
                post.to_string().chars().take(300).collect::<String>()
            ))),
            // scheduled/processing/draft-under-review: accepted, poll later.
            _ => Ok(PublishOutcome::Accepted {
                pending_data: json!({"post_id": post.get("_id")}),
            }),
        }
    }

    async fn check_progress(
        &self,
        _account: &SocialAccount,
        credential: &Credential,
        pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        let post_id = pending_data
            .get("post_id")
            .and_then(Value::as_str)
            .ok_or_else(|| SocialError::InvalidConfig("pending_data lacks post_id".into()))?;
        let base = Self::base(credential);
        let response = self
            .client
            .get(format!("{base}/posts/{post_id}"))
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
            .send()
            .await?;
        let payload: Value = response.json().await?;
        let post = payload.get("post").cloned().unwrap_or(payload);
        match post.get("status").and_then(Value::as_str).unwrap_or("unknown") {
            "published" | "posted" | "live" => {
                Ok(PendingProgress::Completed(Self::extract_result(&post)))
            }
            "failed" | "error" => Err(SocialError::PlatformError(format!(
                "zernio post {post_id} failed: {}",
                post.to_string().chars().take(300).collect::<String>()
            ))),
            _ => Ok(PendingProgress::Pending {
                pending_data: json!({"post_id": post_id}),
            }),
        }
    }

    async fn read(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        kind: ReadKind,
        query: Value,
    ) -> SocialResult<Value> {
        match kind {
            ReadKind::PostStatus => {
                let post_id = query
                    .get("post_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| SocialError::InvalidConfig("post_id required".into()))?;
                let base = Self::base(credential);
                let response = self
                    .client
                    .get(format!("{base}/posts/{post_id}"))
                    .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
                    .send()
                    .await?;
                let payload: Value = response.json().await?;
                Ok(match payload.get("post") {
                    Some(post) => match post.get("status").and_then(Value::as_str) {
                        Some("published") | Some("posted") | Some("live") => {
                            serde_json::to_value(PostStatus::Published(Self::extract_result(post)))?
                        }
                        Some("failed") | Some("error") => serde_json::to_value(PostStatus::Failed {
                            reason: post.to_string().chars().take(300).collect(),
                        })?,
                        _ => serde_json::to_value(PostStatus::Processing {
                            pending_data: json!({"post_id": post_id}),
                        })?,
                    },
                    None => serde_json::to_value(PostStatus::NotFound)?,
                })
            }
            ReadKind::AccountStatus => {
                let base = Self::base(credential);
                let response = self
                    .client
                    .get(format!("{base}/accounts"))
                    .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
                    .send()
                    .await?;
                let body: Value = response.json().await?;
                // Surface the resolved account's profile stats (followersCount
                // lives under metadata.profileData) alongside the raw list.
                let mut out = json!({"accounts": body.get("accounts").cloned().unwrap_or(Value::Null)});
                if let Ok(account_id) = self.resolve_account_id(credential, account).await {
                    if let Some(entry) = body
                        .get("accounts")
                        .and_then(Value::as_array)
                        .and_then(|a| {
                            a.iter().find(|e| {
                                e.get("_id").and_then(Value::as_str) == Some(account_id.as_str())
                            })
                        })
                    {
                        let pd = entry.pointer("/metadata/profileData").cloned().unwrap_or(Value::Null);
                        let num = |k: &str| pd.get(k).and_then(Value::as_i64);
                        // Facebook Pages carry it beside the profile data.
                        if let Some(f) = num("followersCount")
                            .or_else(|| entry.get("followersCount").and_then(Value::as_i64))
                        {
                            out["followers"] = json!(f);
                        }
                        if let Some(p) = num("postsCount").or_else(|| num("mediaCount")) {
                            out["posts"] = json!(p);
                        }
                    }
                }
                Ok(out)
            }
            ReadKind::CommentedPosts | ReadKind::PostComments | ReadKind::PostMetrics => {
                self.engage_read(account, credential, kind, &query).await
            }
            ReadKind::RecentPosts => {
                // One call returns every post with its analytics — the digest's
                // per-source engagement numbers for all Zernio platforms.
                let base = Self::base(credential);
                let account_id = self.resolve_account_id(credential, account).await?;
                let limit = query.get("limit").and_then(Value::as_u64).unwrap_or(100).min(200);
                // `all` reads every page of the past year, for totals; the
                // default is the newest posts of the last 90 days.
                let all = query.get("all").and_then(Value::as_bool) == Some(true);
                let mut fetched: Vec<Value> = Vec::new();
                for page in 1..=MAX_ANALYTICS_PAGES {
                    let mut params = vec![
                        ("accountId", account_id.clone()),
                        ("limit", limit.min(100).to_string()),
                        ("page", page.to_string()),
                    ];
                    if all {
                        let from = chrono::Utc::now() - chrono::Duration::days(365);
                        params.push(("fromDate", from.format("%Y-%m-%d").to_string()));
                    }
                    let response = self
                        .client
                        .get(format!("{base}/analytics"))
                        .query(&params)
                        .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
                        .send()
                        .await?;
                    let status = response.status().as_u16();
                    let retry_after = response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse().ok());
                    let body: Value = response.json().await.unwrap_or(Value::Null);
                    if !(200..300).contains(&status) {
                        return Err(crate::providers::zernio_engage::api_error(
                            status, &body, retry_after, false,
                        ));
                    }
                    fetched.extend(body.get("posts").and_then(Value::as_array).cloned().unwrap_or_default());
                    // Zernio can return a short page before the last one.
                    let pages = body.pointer("/pagination/pages").and_then(Value::as_u64).unwrap_or(1);
                    if !all || page >= pages {
                        break;
                    }
                }
                let posts = fetched
                    .into_iter()
                    .take(if all { usize::MAX } else { limit as usize })
                    .filter_map(|p| {
                        let at = p
                            .get("publishedAt")
                            .or_else(|| p.get("scheduledFor"))
                            .and_then(Value::as_str)?;
                        let a = p.get("analytics").cloned().unwrap_or(Value::Null);
                        let num = |keys: &[&str]| -> Option<u64> {
                            keys.iter()
                                .find_map(|k| a.get(*k).and_then(Value::as_u64))
                        };
                        let mut out = json!({
                            "text": p.get("content").and_then(Value::as_str).unwrap_or(""),
                            "created_at": at,
                        });
                        if let Some(c) = num(&["comments", "replies"]) {
                            out["comments"] = json!(c);
                        }
                        if let Some(l) = num(&["likes", "reactions", "upvotes"]) {
                            out["upvotes"] = json!(l);
                        }
                        if let Some(v) = num(&["views"]) {
                            out["views"] = json!(v);
                        }
                        if let Some(s) = num(&["shares", "reposts"]) {
                            out["shares"] = json!(s);
                        }
                        if let Some(m) = p.get("mediaType").and_then(Value::as_str) {
                            out["media"] = json!(m);
                        }
                        if let Some(u) = p.get("platformPostUrl").and_then(Value::as_str) {
                            out["url"] = json!(u);
                        }
                        Some(out)
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"posts": posts}))
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "zernio does not implement {kind:?}"
            ))),
        }
    }

    async fn act(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        kind: ActKind,
        payload: Value,
    ) -> SocialResult<Value> {
        match kind {
            ActKind::Reply | ActKind::LikeComment | ActKind::LikePost => {
                self.engage_act(account, credential, kind, &payload).await
            }
            other => Err(SocialError::InvalidConfig(format!(
                "zernio does not implement action {other:?}"
            ))),
        }
    }

    fn classify_error(&self, status: u16, body: &str) -> Option<SocialError> {
        if status == 429 {
            return Some(SocialError::RateLimited(60));
        }
        if status == 401 || status == 403 {
            return Some(SocialError::AuthFailed(format!(
                "zernio auth HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            )));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn acct(platform: &str) -> SocialAccount {
        SocialAccount {
            id: format!("{platform}_test"),
            platform: platform.into(),
            provider: Some("zernio".into()),
            label: Some("t3ratech".into()),
            credential_ref: "zernio-key".into(),
            credential_refs: HashMap::new(),
            credential_fields: HashMap::new(),
            policy: None,
            disabled: false,
        }
    }

    #[test]
    fn platform_entry_includes_video_disclosure_and_reel_fields() {
        let provider = ZernioProvider::new();

        let ig = PostContent {
            text: "reel".into(),
            media: vec![],
            settings: json!({
                "share_to_feed": true,
                "content_type": "reels",
                "thumbnail_url": "https://93.184.216.34/cover.jpg"
            }),
        };
        let entry = provider
            .platform_entry(&acct("instagram"), "acc-1", &ig)
            .expect("valid IG reel entry");
        assert_eq!(entry["platformSpecificData"]["shareToFeed"], true);
        assert!(entry["platformSpecificData"].get("contentType").is_none());
        assert_eq!(
            entry["platformSpecificData"]["thumbnailUrl"],
            "https://93.184.216.34/cover.jpg"
        );

        let yt = PostContent {
            text: "short".into(),
            media: vec![],
            settings: json!({
                "title": "Test Short",
                "contains_synthetic_media": true,
                "visibility": "public"
            }),
        };
        let yt_entry = provider
            .platform_entry(&acct("youtube"), "acc-2", &yt)
            .expect("valid YT short entry");
        assert_eq!(yt_entry["platformSpecificData"]["containsSyntheticMedia"], true);
        assert_eq!(yt_entry["platformSpecificData"]["visibility"], "public");

        let tt = PostContent {
            text: "tiktok".into(),
            media: vec![],
            settings: json!({"contains_synthetic_media": true}),
        };
        let settings = tiktok_settings(&tt);
        assert_eq!(settings["privacyLevel"], "PUBLIC_TO_EVERYONE");
        assert_eq!(settings["videoMadeWithAi"], true);
        assert_eq!(settings["contentPreviewConfirmed"], true);

        let threads = provider
            .platform_entry(&acct("threads"), "acc-4", &tt)
            .expect("valid Threads entry");
        assert_eq!(threads["platformSpecificData"]["isAiGenerated"], true);

        let fb = PostContent {
            text: "reel".into(),
            media: vec![],
            settings: json!({"content_type": "reel"}),
        };
        let fb_entry = provider
            .platform_entry(&acct("facebook"), "acc-5", &fb)
            .expect("valid Facebook reel entry");
        assert_eq!(fb_entry["platformSpecificData"]["contentType"], "reel");
    }

    /// Answer `count` requests with `reply(base, request_index)`, then hang up.
    /// Returns the base URL and the requests seen.
    async fn stub_server(
        count: usize,
        reply: impl Fn(&str, usize) -> Value + Send + 'static,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server_base = base.clone();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for index in 0..count {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let Some(end) = text.find("\r\n\r\n") else { continue };
                    let length: usize = text
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    if request.len() >= end + 4 + length || n == 0 {
                        break;
                    }
                }
                let body = reply(&server_base, index).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                seen.push(String::from_utf8_lossy(&request).to_string());
            }
            seen
        });
        (base, server)
    }

    /// Totals read every page, past a short one.
    #[tokio::test]
    async fn recent_posts_can_read_every_page() {
        let (base, server) = stub_server(2, |_, index| {
            let video = json!({"publishedAt": "2026-12-01T00:00:00Z", "mediaType": "video",
                "platformPostUrl": format!("https://example.com/{index}")});
            json!({"posts": [video], "pagination": {"pages": 2}})
        })
        .await;
        let mut credential = Credential::new("k");
        credential.fields.push(("base_url".into(), base));
        credential.fields.push(("account_id".into(), "a1".into()));
        let read = ZernioProvider::new()
            .read(&acct("threads"), &credential, ReadKind::RecentPosts, json!({"all": true}))
            .await
            .unwrap();
        assert_eq!(read["posts"].as_array().unwrap().len(), 2);
        assert_eq!(read["posts"][1]["url"], "https://example.com/1");
        let seen = server.await.unwrap();
        assert!(seen[1].contains("page=2") && seen[1].contains("fromDate="), "{}", seen[1]);
    }

    /// A file is put to the presigned link without the API key, and the post
    /// gets the public URL.
    #[tokio::test]
    async fn local_media_is_uploaded_through_a_presigned_link() {
        let (base, server) = stub_server(2, |server_base, _| {
            json!({
                "uploadUrl": format!("{server_base}/storage/v.mp4"),
                "publicUrl": "https://media.example.com/v.mp4",
            })
        })
        .await;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("v.mp4");
        std::fs::write(&file, b"the video bytes").unwrap();
        let mut credential = Credential::new("secret-key");
        credential.fields.push(("base_url".into(), base));
        let item = MediaItem {
            source: MediaSource::Path { path: file.display().to_string() },
            mime: Some("video/mp4".into()),
            alt_text: None,
        };
        let entry = ZernioProvider::new().media_entry(&credential, &item).await.unwrap();
        assert_eq!(entry, json!({"type": "video", "url": "https://media.example.com/v.mp4"}));

        // The server has hung up, so the next upload fails before any post.
        let post = PostContent { text: "t".into(), media: vec![item.clone()], settings: Value::Null };
        credential.fields.push(("account_id".into(), "a1".into()));
        let failed = ZernioProvider::new().publish(&acct("youtube"), &credential, post).await;
        assert!(matches!(failed, Err(SocialError::NotSent(_))), "{failed:?}");

        let seen = server.await.unwrap();
        assert!(seen[0].starts_with("POST /media/presign "), "{}", seen[0]);
        assert!(seen[0].contains("\"contentType\":\"video/mp4\""), "{}", seen[0]);
        assert!(seen[1].starts_with("PUT /storage/v.mp4 "), "{}", seen[1]);
        assert!(seen[1].ends_with("the video bytes"), "{}", seen[1]);
        assert!(!seen[1].contains("secret-key"), "the API key must not go to storage");
    }

    /// A picture handed over as bytes (the Instagram card) is stored under a
    /// name that says it is a JPEG.
    #[tokio::test]
    async fn picture_bytes_are_uploaded_as_a_jpeg() {
        let (base, server) = stub_server(2, |server_base, _| {
            json!({
                "uploadUrl": format!("{server_base}/storage/card.jpg"),
                "publicUrl": "https://media.example.com/card.jpg",
            })
        })
        .await;
        let mut credential = Credential::new("secret-key");
        credential.fields.push(("base_url".into(), base));
        let item = MediaItem {
            source: MediaSource::Bytes { data: "/9j/2Q==".into() },
            mime: Some("image/jpeg".into()),
            alt_text: None,
        };
        let entry = ZernioProvider::new().media_entry(&credential, &item).await.unwrap();
        assert_eq!(entry, json!({"type": "image", "url": "https://media.example.com/card.jpg"}));
        let seen = server.await.unwrap();
        assert!(seen[0].contains(".jpg\"") && seen[0].contains("\"contentType\":\"image/jpeg\""), "{}", seen[0]);
    }

    #[test]
    fn a_linkedin_post_names_its_organization_or_is_refused() {
        let provider = ZernioProvider::new();
        let content = PostContent { text: "hello".into(), media: vec![], settings: json!({}) };
        let mut account = acct("linkedin");
        for bad in [None, Some(""), Some("42"), Some("urn:li:organization:"), Some("urn:li:person:abc")] {
            account.credential_fields.clear();
            if let Some(urn) = bad {
                account.credential_fields.insert("organization_urn".into(), urn.into());
            }
            let refused = provider.platform_entry(&account, "acc", &content);
            assert!(matches!(refused, Err(SocialError::InvalidConfig(_))), "{bad:?} must be refused");
        }
        account.credential_fields.insert("organization_urn".into(), "urn:li:organization:42".into());
        let entry = provider.platform_entry(&account, "acc", &content).expect("a named organization");
        assert_eq!(entry["platformSpecificData"]["organizationUrn"], "urn:li:organization:42");
    }

    #[test]
    fn platform_entry_rejects_private_thumbnail_url() {
        let provider = ZernioProvider::new();
        let bad = PostContent {
            text: "reel".into(),
            media: vec![],
            settings: json!({"thumbnail_url": "http://127.0.0.1/secret.jpg"}),
        };
        assert!(provider
            .platform_entry(&acct("instagram"), "acc-1", &bad)
            .is_err());
    }
}

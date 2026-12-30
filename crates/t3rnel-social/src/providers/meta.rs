// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Meta transport — Facebook Graph API covering three platforms:
//! `facebook` (Page feed), `instagram` (Business/Creator media container),
//! `threads` (Threads API, same graph host).
//!
//! Auth: a long-lived Page/System-User access token in
//! `credential.secret`, passed as `access_token`. Per-platform target ids
//! come from credential fields: `page_id`, `ig_user_id`, `threads_user_id`
//! (each falls back to `account.credential_fields`).
//!
//! Instagram and Threads media posts need a *public* media URL — bytes and
//! local paths cannot be handed to Meta's fetchers, so only
//! `MediaSource::Url` is accepted for them. Text-only Threads posts use
//! `media_type=TEXT` and need no media at all.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::{SocialError, SocialResult};
use crate::provider::{
    Credential, MediaSource, PostContent, PostResult, PublishOutcome, SocialProvider,
};
use crate::types::{ActKind, ReadKind, SocialAccount};

const BASE: &str = "https://graph.facebook.com/v21.0";
const THREADS_BASE: &str = "https://graph.threads.net";
/// Refresh a Threads long-lived token once it has less than this long to live.
const THREADS_REFRESH_WITHIN_SECS: i64 = 14 * 24 * 3600;
/// Meta only refreshes tokens at least this old.
const THREADS_MIN_REFRESH_AGE_SECS: i64 = 24 * 3600;
/// Per-post insights calls are one request each; cap the fan-out.
const THREADS_INSIGHTS_POSTS: usize = 30;
/// Threads has no "posts with comments" edge: each recent thread is probed
/// for replies, capped so one inbox poll stays cheap.
const THREADS_COMMENT_SCAN_POSTS: usize = 15;
const THREADS_COMMENT_SCAN_REPLIES: usize = 10;

/// Platforms this transport covers.
pub const PLATFORMS: &[&str] = &["facebook", "instagram", "threads"];

/// Credential fields naming the posting target per platform.
const FIELD_BY_PLATFORM: &[(&str, &str)] = &[
    ("facebook", "page_id"),
    ("instagram", "ig_user_id"),
    ("threads", "threads_user_id"),
];

/// On-disk state for a self-refreshing Threads token
/// (`credential_fields.token_file`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ThreadsTokenState {
    token: String,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    issued_at: Option<i64>,
}

/// A Meta call refused for a missing permission (`pages_read_user_content`,
/// `threads_manage_replies`, `threads_read_replies`, …) is a configuration
/// fact about that one call — downgrading it keeps a scope gap from halting
/// the whole account. Real auth failures (bad/expired token, codes 190/102)
/// still halt.
fn downgrade_permission_error(e: SocialError) -> SocialError {
    match &e {
        SocialError::AuthFailed(msg)
            if msg.contains("permission")
                || msg.contains("scope")
                || msg.contains("not allowed")
                || msg.contains("(#200)")
                || msg.contains("(#10)") =>
        {
            SocialError::InvalidConfig(format!("meta permission missing: {msg}"))
        }
        _ => e,
    }
}

pub struct MetaProvider {
    client: reqwest::Client,
}

impl MetaProvider {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    /// Target id for the account's platform (field override → account fields).
    fn target_id<'a>(account: &'a SocialAccount, credential: &'a Credential) -> SocialResult<&'a str> {
        let field = FIELD_BY_PLATFORM
            .iter()
            .find(|(p, _)| *p == account.platform)
            .map(|(_, f)| *f)
            .ok_or_else(|| {
                SocialError::InvalidConfig(format!("meta does not serve {}", account.platform))
            })?;
        credential
            .field(field)
            .or_else(|| account.credential_fields.get(field).map(String::as_str))
            .ok_or_else(|| {
                SocialError::InvalidConfig(format!(
                    "meta {} needs credential field '{field}'",
                    account.platform
                ))
            })
    }

    /// First public media URL, if any. Meta cannot fetch bytes or paths.
    fn media_url(content: &PostContent) -> Option<String> {
        content.media.iter().find_map(|m| match &m.source {
            MediaSource::Url { url } => Some(url.clone()),
            _ => None,
        })
    }

    /// Access token for Threads calls. When the credential carries a
    /// `token_file` field, the token lives in that JSON file
    /// (`{"token","expires_at","issued_at"}`) and is refreshed via
    /// `th_refresh_token` before expiry — the env credential is only the
    /// bootstrap/fallback. Facebook/Instagram always use `credential.secret`.
    async fn threads_token(
        &self,
        account: &SocialAccount,
        credential: &Credential,
    ) -> SocialResult<String> {
        let path = credential
            .field("token_file")
            .or_else(|| account.credential_fields.get("token_file").map(String::as_str));
        let Some(path) = path else {
            return Ok(credential.secret.to_string());
        };
        let now = chrono::Utc::now().timestamp();
        let mut state = Self::read_token_file(path)?;
        let expiring = state
            .expires_at
            .map(|e| e - now < THREADS_REFRESH_WITHIN_SECS)
            .unwrap_or(true);
        let old_enough = state
            .issued_at
            .map(|i| now - i > THREADS_MIN_REFRESH_AGE_SECS)
            .unwrap_or(true);
        if expiring && old_enough {
            // A failed refresh must not block posting: try the stored
            // token anyway — Meta rejects it cleanly if it is dead.
            if let Ok(new_state) = self.refresh_threads_token(&state.token).await {
                state = new_state;
                Self::write_token_file(path, &state)?;
            }
        }
        Ok(state.token)
    }

    fn read_token_file(path: &str) -> SocialResult<ThreadsTokenState> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            SocialError::InvalidConfig(format!("threads token_file {path}: {e}"))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            SocialError::InvalidConfig(format!("threads token_file {path} is not JSON: {e}"))
        })
    }

    fn write_token_file(path: &str, state: &ThreadsTokenState) -> SocialResult<()> {
        let tmp = format!("{path}.tmp");
        let body = serde_json::to_string(state)
            .map_err(|e| SocialError::InvalidConfig(format!("token_file serialize: {e}")))?;
        std::fs::write(&tmp, body)
            .and_then(|_| std::fs::rename(&tmp, path))
            .map_err(|e| SocialError::InvalidConfig(format!("threads token_file write: {e}")))
    }

    /// Credential with the resolved (possibly refreshed) Threads token.
    async fn threads_credential(
        &self,
        account: &SocialAccount,
        credential: &Credential,
    ) -> SocialResult<Credential> {
        let token = self.threads_token(account, credential).await?;
        let mut cred = Credential::new(token);
        for (k, v) in &credential.fields {
            cred = cred.with_field(k.clone(), v.clone());
        }
        Ok(cred)
    }

    /// `GET /refresh_access_token?grant_type=th_refresh_token` — no secret
    /// needed, the long-lived token refreshes itself for another 60 days.
    async fn refresh_threads_token(&self, token: &str) -> SocialResult<ThreadsTokenState> {
        let body = self
            .client
            .get(format!("{THREADS_BASE}/refresh_access_token"))
            .query(&[
                ("grant_type", "th_refresh_token"),
                ("access_token", token),
            ])
            .send()
            .await?;
        let status = body.status();
        let json: Value = body.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(SocialError::PlatformError(format!(
                "threads refresh HTTP {}: {}",
                status,
                json.pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            )));
        }
        let new_token = json
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SocialError::PlatformError(format!("threads refresh returned no token: {json}"))
            })?
            .to_string();
        let ttl = json.get("expires_in").and_then(Value::as_i64).unwrap_or(5_184_000);
        let now = chrono::Utc::now().timestamp();
        Ok(ThreadsTokenState {
            token: new_token,
            expires_at: Some(now + ttl),
            issued_at: Some(now),
        })
    }

    async fn get(
        &self,
        base: &str,
        credential: &Credential,
        path: &str,
        query: &[(&str, &str)],
    ) -> SocialResult<Value> {
        let req = self
            .client
            .get(format!("{base}{path}"))
            .query(query)
            .query(&[("access_token", credential.secret.as_str().to_string())]);
        let response = req.send().await?;
        Self::decode(response).await
    }

    async fn post_form(
        &self,
        base: &str,
        credential: &Credential,
        path: &str,
        fields: Vec<(String, String)>,
    ) -> SocialResult<Value> {
        let mut form = reqwest::multipart::Form::new();
        for (k, v) in fields {
            form = form.text(k, v);
        }
        form = form.text("access_token", credential.secret.as_str().to_string());
        let response = self
            .client
            .post(format!("{base}{path}"))
            .multipart(form)
            .send()
            .await?;
        Self::decode(response).await
    }

    /// `DELETE /{object-id}` — Graph API deletes own content this way.
    async fn del(&self, base: &str, credential: &Credential, path: &str) -> SocialResult<Value> {
        let response = self
            .client
            .delete(format!("{base}{path}"))
            .query(&[("access_token", credential.secret.as_str().to_string())])
            .send()
            .await?;
        Self::decode(response).await
    }

    async fn decode(response: reqwest::Response) -> SocialResult<Value> {
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            // Graph API reports errors in-band with HTTP 200.
            if let Some(err) = body.get("error") {
                return Err(Self::graph_error(err));
            }
            return Ok(body);
        }
        let message = body
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error")
            .to_string();
        let code = body.pointer("/error/code").and_then(Value::as_i64);
        Err(Self::classify(status.as_u16(), code, &message))
    }

    fn graph_error(err: &Value) -> SocialError {
        let code = err.get("code").and_then(Value::as_i64);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("graph error")
            .to_string();
        Self::classify(400, code, &message)
    }

    fn classify(status: u16, code: Option<i64>, message: &str) -> SocialError {
        // Meta error codes: 190 token invalid, 102 session invalid,
        // 4/17/32/613/80004 rate limits.
        match code {
            Some(190) | Some(102) => {
                return SocialError::AuthFailed(format!("meta auth error {code:?}: {message}"));
            }
            Some(4) | Some(17) | Some(32) | Some(613) | Some(80004) => {
                return SocialError::RateLimited(300);
            }
            _ => {}
        }
        if status == 401 || status == 403 {
            return SocialError::AuthFailed(format!("meta HTTP {status}: {message}"));
        }
        if status == 429 {
            return SocialError::RateLimited(300);
        }
        SocialError::PlatformError(format!("meta HTTP {status} (code {code:?}): {message}"))
    }

    async fn publish_facebook(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: &PostContent,
    ) -> SocialResult<PublishOutcome> {
        let page = Self::target_id(account, credential)?.to_string();
        // Photo posts when a public image URL is present.
        if let Some(url) = Self::media_url(content) {
            let body = self
                .post_form(
                    BASE,
                    credential,
                    &format!("/{page}/photos"),
                    vec![
                        ("url".to_string(), url),
                        ("caption".to_string(), content.text.clone()),
                    ],
                )
                .await?;
            let id = body.get("post_id").and_then(Value::as_str).unwrap_or_default();
            return Ok(PublishOutcome::Published(PostResult {
                platform_post_id: id.to_string(),
                platform_url: format!("https://www.facebook.com/{id}"),
                metadata: body,
            }));
        }
        let body = self
            .post_form(
                BASE,
                credential,
                &format!("/{page}/feed"),
                vec![("message".to_string(), content.text.clone())],
            )
            .await?;
        let id = body.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        Ok(PublishOutcome::Published(PostResult {
            platform_url: format!("https://www.facebook.com/{id}"),
            platform_post_id: id,
            metadata: body,
        }))
    }

    async fn publish_instagram(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: &PostContent,
    ) -> SocialResult<PublishOutcome> {
        let ig_user = Self::target_id(account, credential)?.to_string();
        let media = Self::media_url(content).ok_or_else(|| {
            SocialError::InvalidMedia(
                "instagram requires media; only MediaSource::Url with a public URL is supported"
                    .into(),
            )
        })?;
        let created = self
            .post_form(
                BASE,
                credential,
                &format!("/{ig_user}/media"),
                vec![
                    ("media_type".to_string(), "IMAGE".to_string()),
                    ("image_url".to_string(), media),
                    ("caption".to_string(), content.text.clone()),
                ],
            )
            .await?;
        let creation_id = created
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SocialError::PlatformError(format!("instagram media container lacks id: {created}"))
            })?
            .to_string();
        let body = self
            .post_form(
                BASE,
                credential,
                &format!("/{ig_user}/media_publish"),
                vec![("creation_id".to_string(), creation_id)],
            )
            .await?;
        let id = body.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        Ok(PublishOutcome::Published(PostResult {
            platform_post_id: id.clone(),
            platform_url: format!("https://www.instagram.com/p/{id}/"),
            metadata: body,
        }))
    }

    async fn publish_threads(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: &PostContent,
    ) -> SocialResult<PublishOutcome> {
        let cred = self.threads_credential(account, credential).await?;
        let user = Self::target_id(account, &cred)?.to_string();
        let has_media = !content.media.is_empty();
        let media_url = Self::media_url(content);
        if has_media && media_url.is_none() {
            return Err(SocialError::InvalidMedia(
                "threads media needs a public MediaSource::Url".into(),
            ));
        }
        let mut fields = vec![
            ("text".to_string(), content.text.clone()),
            (
                "media_type".to_string(),
                if media_url.is_some() { "IMAGE" } else { "TEXT" }.to_string(),
            ),
        ];
        if let Some(url) = media_url {
            fields.push(("image_url".to_string(), url));
        }
        let created = self
            .post_form(THREADS_BASE, &cred, &format!("/{user}/threads"), fields)
            .await?;
        let creation_id = created
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SocialError::PlatformError(format!("threads container lacks id: {created}"))
            })?
            .to_string();
        let body = self
            .post_form(
                THREADS_BASE,
                &cred,
                &format!("/{user}/threads_publish"),
                vec![("creation_id".to_string(), creation_id)],
            )
            .await?;
        let id = body.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        // Resolve the public permalink.
        let url = self
            .get(
                THREADS_BASE,
                &cred,
                &format!("/{id}"),
                &[("fields", "permalink")],
            )
            .await
            .ok()
            .and_then(|v| {
                v.get("permalink")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        Ok(PublishOutcome::Published(PostResult {
            platform_post_id: id,
            platform_url: url,
            metadata: body,
        }))
    }
}

impl Default for MetaProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SocialProvider for MetaProvider {
    fn identifier(&self) -> &'static str {
        "meta"
    }

    fn platforms(&self) -> &'static [&'static str] {
        PLATFORMS
    }

    fn credential_fields(&self) -> &'static [&'static str] {
        &["page_id", "ig_user_id", "threads_user_id"]
    }

    /// Meta is only sent images it can fetch from a public URL. Files, bytes
    /// and video go to the next provider on the route.
    fn accepts(&self, content: &PostContent) -> bool {
        content.media.iter().all(|m| {
            matches!(m.source, MediaSource::Url { .. })
                && !m.mime.as_deref().is_some_and(|mime| mime.starts_with("video"))
        })
    }

    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome> {
        match account.platform.as_str() {
            "facebook" => self.publish_facebook(account, credential, &content).await,
            "instagram" => self.publish_instagram(account, credential, &content).await,
            "threads" => self.publish_threads(account, credential, &content).await,
            other => Err(SocialError::InvalidConfig(format!(
                "meta does not serve {other}"
            ))),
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
            ReadKind::RecentPosts => {
                // Threads reads need the self-refreshing token and the
                // threads graph host; facebook/instagram use the page token.
                let threads_cred;
                let (credential, base) = if account.platform == "threads" {
                    threads_cred = self.threads_credential(account, credential).await?;
                    (&threads_cred, THREADS_BASE)
                } else {
                    (credential, BASE)
                };
                let target = Self::target_id(account, credential)?.to_string();
                let (edge, fields) = match account.platform.as_str() {
                    "facebook" => (
                        "posts",
                        "message,created_time,likes.summary(true).limit(0),comments.summary(true).limit(0)",
                    ),
                    "instagram" => (
                        "media",
                        "caption,timestamp,like_count,comments_count",
                    ),
                    "threads" => ("threads", "text,timestamp"),
                    other => {
                        return Err(SocialError::InvalidConfig(format!(
                            "meta does not serve {other}"
                        )))
                    }
                };
                let payload = self
                    .get(
                        base,
                        credential,
                        &format!("/{target}/{edge}"),
                        &[("fields", fields), ("limit", "50")],
                    )
                    .await?;
                let is_threads = account.platform == "threads";
                let mut posts = payload
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|p| {
                        let at = p
                            .get("created_time")
                            .or_else(|| p.get("timestamp"))
                            .and_then(Value::as_str)?;
                        // Threads returns "+0000"; the digest parses RFC 3339.
                        let at = if is_threads {
                            at.replacen("+0000", "+00:00", 1)
                        } else {
                            at.to_string()
                        };
                        let comments = p
                            .pointer("/comments/summary/total_count")
                            .or_else(|| p.get("comments_count"))
                            .and_then(Value::as_u64);
                        let likes = p
                            .pointer("/likes/summary/total_count")
                            .or_else(|| p.get("like_count"))
                            .and_then(Value::as_u64);
                        let mut out = json!({
                            "id": p.get("id").and_then(Value::as_str).unwrap_or(""),
                            "text": p
                                .get("message")
                                .or_else(|| p.get("caption"))
                                .or_else(|| p.get("text"))
                                .and_then(Value::as_str)
                                .unwrap_or(""),
                            "created_at": at,
                        });
                        if let Some(c) = comments {
                            out["comments"] = json!(c);
                        }
                        if let Some(l) = likes {
                            out["upvotes"] = json!(l);
                        }
                        Some(out)
                    })
                    .collect::<Vec<_>>();
                // Threads exposes engagement only through per-media insights
                // (likes/replies/reposts/quotes). Fetch it for the most recent
                // posts — one call each, capped so a deep read stays cheap.
                if is_threads {
                    for post in posts.iter_mut().take(THREADS_INSIGHTS_POSTS) {
                        let id = post.get("id").and_then(Value::as_str).unwrap_or("");
                        if id.is_empty() {
                            continue;
                        }
                        if let Ok(insights) = self
                            .get(
                                THREADS_BASE,
                                credential,
                                &format!("/{id}/insights"),
                                &[("metric", "likes,replies,reposts,quotes")],
                            )
                            .await
                        {
                            let metric = |name: &str| -> Option<u64> {
                                insights
                                    .get("data")
                                    .and_then(Value::as_array)?
                                    .iter()
                                    .find(|m| m.get("name").and_then(Value::as_str) == Some(name))
                                    .and_then(|m| m.pointer("/values/0/value"))
                                    .and_then(Value::as_u64)
                            };
                            let replies = metric("replies");
                            let engagement = ["likes", "reposts", "quotes"]
                                .iter()
                                .filter_map(|m| metric(m))
                                .sum::<u64>();
                            if let Some(r) = replies {
                                post["comments"] = json!(r);
                            }
                            if engagement > 0 {
                                post["upvotes"] = json!(engagement);
                            }
                        }
                    }
                }
                for post in &mut posts {
                    if let Some(o) = post.as_object_mut() {
                        o.remove("id");
                    }
                }
                Ok(json!({"posts": posts}))
            }
            ReadKind::AccountStatus => {
                let threads_cred;
                let (credential, base) = if account.platform == "threads" {
                    threads_cred = self.threads_credential(account, credential).await?;
                    (&threads_cred, THREADS_BASE)
                } else {
                    (credential, BASE)
                };
                let target = Self::target_id(account, credential)?.to_string();
                // Fields each platform's profile object actually exposes.
                let fields = match account.platform.as_str() {
                    "facebook" => "followers_count,fan_count,name",
                    "instagram" => "followers_count,media_count,username",
                    "threads" => "username,name,threads_biography",
                    other => {
                        return Err(SocialError::InvalidConfig(format!(
                            "meta does not serve {other}"
                        )))
                    }
                };
                let profile = self
                    .get(base, credential, &format!("/{target}"), &[("fields", fields)])
                    .await?;
                let mut out = json!({});
                let num = |keys: &[&str]| -> Option<i64> {
                    keys.iter()
                        .find_map(|k| profile.get(*k).and_then(Value::as_i64))
                };
                match account.platform.as_str() {
                    "facebook" => {
                        if let Some(f) = num(&["followers_count", "fan_count"]) {
                            out["followers"] = json!(f);
                        }
                    }
                    "instagram" => {
                        if let Some(f) = profile.get("followers_count").and_then(Value::as_i64) {
                            out["followers"] = json!(f);
                        }
                        if let Some(m) = profile.get("media_count").and_then(Value::as_i64) {
                            out["posts"] = json!(m);
                        }
                    }
                    // Threads exposes no follower count on the user object.
                    _ => {}
                }
                // The handle, where the platform reports one — outbound
                // engagement needs it to skip our own posts in search hits.
                if let Some(u) = profile.get("username").and_then(Value::as_str) {
                    out["username"] = json!(u);
                }
                Ok(out)
            }
            ReadKind::CommentedPosts => {
                let threads_cred;
                let (credential, base) = if account.platform == "threads" {
                    threads_cred = self.threads_credential(account, credential).await?;
                    (&threads_cred, THREADS_BASE)
                } else {
                    (credential, BASE)
                };
                let target = Self::target_id(account, credential)?.to_string();
                match account.platform.as_str() {
                    "facebook" => {
                        let payload = self
                            .get(
                                base,
                                credential,
                                &format!("/{target}/posts"),
                                &[(
                                    "fields",
                                    "id,message,created_time,permalink_url,likes.summary(true).limit(0),comments.summary(true).limit(0)",
                                ), ("limit", "25")],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        let posts: Vec<Value> = payload
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|p| {
                                let count = p
                                    .pointer("/comments/summary/total_count")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0);
                                if count == 0 {
                                    return None;
                                }
                                Some(json!({
                                    "id": p.get("id").and_then(Value::as_str).unwrap_or(""),
                                    "comment_count": count,
                                    "like_count": p.pointer("/likes/summary/total_count").cloned().unwrap_or(Value::Null),
                                    "permalink": p.get("permalink_url").cloned().unwrap_or(Value::Null),
                                    "created": p.get("created_time").cloned().unwrap_or(Value::Null),
                                    "text": p.get("message").and_then(Value::as_str).map(|t| t.chars().take(280).collect::<String>()),
                                }))
                            })
                            .collect();
                        Ok(json!({"posts": posts}))
                    }
                    "threads" => {
                        let payload = self
                            .get(
                                base,
                                credential,
                                &format!("/{target}/threads"),
                                &[("fields", "id,text,timestamp,permalink"), ("limit", "25")],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        let mut posts = Vec::new();
                        for p in payload
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .take(THREADS_COMMENT_SCAN_POSTS)
                        {
                            let id = p.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                            if id.is_empty() {
                                continue;
                            }
                            // One cheap probe per thread: does it have replies?
                            let lim = THREADS_COMMENT_SCAN_REPLIES.to_string();
                            let replies = self
                                .get(
                                    base,
                                    credential,
                                    &format!("/{id}/replies"),
                                    &[("fields", "id"), ("limit", lim.as_str())],
                                )
                                .await;
                            let count = match replies {
                                Ok(r) => r
                                    .get("data")
                                    .and_then(Value::as_array)
                                    .map(|a| a.len() as u64)
                                    .unwrap_or(0),
                                // A permission error on one probe must not sink
                                // the whole scan — skip this thread.
                                Err(_) => continue,
                            };
                            if count == 0 {
                                continue;
                            }
                            posts.push(json!({
                                "id": id,
                                "comment_count": count,
                                "permalink": p.get("permalink").cloned().unwrap_or(Value::Null),
                                "created": p.get("timestamp").cloned().unwrap_or(Value::Null),
                                "text": p.get("text").and_then(Value::as_str).map(|t| t.chars().take(280).collect::<String>()),
                            }));
                        }
                        Ok(json!({"posts": posts}))
                    }
                    "instagram" => {
                        let payload = self
                            .get(
                                base,
                                credential,
                                &format!("/{target}/media"),
                                &[(
                                    "fields",
                                    "id,caption,timestamp,permalink,comments_count,like_count",
                                ), ("limit", "25")],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        let posts: Vec<Value> = payload
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|p| {
                                p.get("comments_count").and_then(Value::as_u64).unwrap_or(0) > 0
                            })
                            .map(|p| {
                                json!({
                                    "id": p.get("id").and_then(Value::as_str).unwrap_or(""),
                                    "comment_count": p.get("comments_count").and_then(Value::as_u64).unwrap_or(0),
                                    "like_count": p.get("like_count").and_then(Value::as_u64),
                                    "permalink": p.get("permalink").cloned().unwrap_or(Value::Null),
                                    "created": p.get("timestamp").cloned().unwrap_or(Value::Null),
                                    "text": p.get("caption").and_then(Value::as_str).map(|t| t.chars().take(280).collect::<String>()),
                                })
                            })
                            .collect();
                        Ok(json!({"posts": posts}))
                    }
                    other => Err(SocialError::InvalidConfig(format!(
                        "meta does not implement commented_posts for {other}"
                    ))),
                }
            }
            ReadKind::PostComments => {
                let threads_cred;
                let (credential, base) = if account.platform == "threads" {
                    threads_cred = self.threads_credential(account, credential).await?;
                    (&threads_cred, THREADS_BASE)
                } else {
                    (credential, BASE)
                };
                let target = Self::target_id(account, credential)?.to_string();
                let post_id = query
                    .get("post_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| SocialError::InvalidConfig("post_id required".into()))?;
                match account.platform.as_str() {
                    "facebook" => {
                        let payload = self
                            .get(
                                base,
                                credential,
                                &format!("/{post_id}/comments"),
                                &[(
                                    "fields",
                                    "id,message,created_time,from{id,name,username},like_count,comments.limit(10){id,message,created_time,from{id,name,username},like_count}",
                                ), ("limit", "50")],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        let comments: Vec<Value> = payload
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|c| {
                                let from = c.get("from").cloned().unwrap_or(Value::Null);
                                let ours = from.get("id").and_then(Value::as_str) == Some(target.as_str());
                                let replies: Vec<Value> = c
                                    .pointer("/comments/data")
                                    .and_then(Value::as_array)
                                    .cloned()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|r| {
                                        let rf = r.get("from").cloned().unwrap_or(Value::Null);
                                        json!({
                                            "id": r.get("id").and_then(Value::as_str).unwrap_or(""),
                                            "text": r.get("message").and_then(Value::as_str).unwrap_or(""),
                                            "created": r.get("created_time").cloned().unwrap_or(Value::Null),
                                            "author": rf.get("username").or_else(|| rf.get("name")).cloned().unwrap_or(Value::Null),
                                            "is_owner": rf.get("id").and_then(Value::as_str) == Some(target.as_str()),
                                        })
                                    })
                                    .collect();
                                json!({
                                    "id": c.get("id").and_then(Value::as_str).unwrap_or(""),
                                    "text": c.get("message").and_then(Value::as_str).unwrap_or(""),
                                    "created": c.get("created_time").cloned().unwrap_or(Value::Null),
                                    "author_id": from.get("id").cloned().unwrap_or(Value::Null),
                                    "author": from.get("username").or_else(|| from.get("name")).cloned().unwrap_or(Value::Null),
                                    "is_owner": ours,
                                    "likes": c.get("like_count").and_then(Value::as_u64).unwrap_or(0),
                                    "reply_count": replies.len() as u64,
                                    "answered_by_us": replies.iter().any(|r| r.get("is_owner").and_then(Value::as_bool) == Some(true)),
                                    "replies": replies,
                                    "replies_complete": true,
                                    "can_reply": !ours,
                                    "url": Value::Null,
                                })
                            })
                            .collect();
                        Ok(json!({"comments": comments}))
                    }
                    "threads" => {
                        // The conversation edge returns every reply flattened,
                        // oldest first, each carrying `replied_to`. Top-level
                        // comments are the ones pointing at the post itself.
                        let payload = self
                            .get(
                                base,
                                credential,
                                &format!("/{post_id}/conversation"),
                                &[(
                                    "fields",
                                    "id,text,timestamp,username,permalink,is_reply_owned_by_me,replied_to",
                                ), ("reverse", "false"), ("limit", "100")],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        let rows = payload
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let id_of = |r: &Value| r.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                        // `replied_to` arrives as `{"id": ...}` on the
                        // conversation edge (a bare string on some edges) —
                        // accept both.
                        let parent_of = |r: &Value| {
                            r.get("replied_to")
                                .and_then(|v| {
                                    v.as_str()
                                        .map(str::to_string)
                                        .or_else(|| v.get("id").and_then(Value::as_str).map(str::to_string))
                                })
                                .unwrap_or_default()
                        };
                        let all_ids: std::collections::HashSet<String> =
                            rows.iter().map(id_of).collect();
                        let to_comment = |r: &Value| json!({
                            "id": id_of(r),
                            "text": r.get("text").and_then(Value::as_str).unwrap_or(""),
                            "created": r.get("timestamp").cloned().unwrap_or(Value::Null),
                            "author": r.get("username").cloned().unwrap_or(Value::Null),
                            "is_owner": r.get("is_reply_owned_by_me").and_then(Value::as_bool).unwrap_or(false),
                        });
                        // Descendants of a top-level comment, chronological.
                        let descendants = |root: &str| -> Vec<Value> {
                            let mut out: Vec<Value> = rows
                                .iter()
                                .filter(|r| {
                                    let mut cur = parent_of(r);
                                    let mut hops = 0;
                                    while !cur.is_empty() && hops < 20 {
                                        if cur == root {
                                            return true;
                                        }
                                        cur = rows
                                            .iter()
                                            .find(|p| id_of(p) == cur)
                                            .map(parent_of)
                                            .unwrap_or_default();
                                        hops += 1;
                                    }
                                    false
                                })
                                .map(to_comment)
                                .collect();
                            out.sort_by_key(|c| {
                                c.get("created").and_then(Value::as_str).unwrap_or("").to_string()
                            });
                            out
                        };
                        let comments: Vec<Value> = rows
                            .iter()
                            .filter(|r| {
                                let parent = parent_of(r);
                                parent == post_id || !all_ids.contains(&parent)
                            })
                            .map(|c| {
                                let replies = descendants(&id_of(c));
                                let is_owner = c
                                    .get("is_reply_owned_by_me")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                json!({
                                    "id": id_of(c),
                                    "text": c.get("text").and_then(Value::as_str).unwrap_or(""),
                                    "created": c.get("timestamp").cloned().unwrap_or(Value::Null),
                                    "author_id": Value::Null,
                                    "author": c.get("username").cloned().unwrap_or(Value::Null),
                                    "is_owner": is_owner,
                                    "likes": Value::Null,
                                    "reply_count": replies.len() as u64,
                                    "answered_by_us": replies.iter().any(|r| r.get("is_owner").and_then(Value::as_bool) == Some(true)),
                                    "replies": replies,
                                    "replies_complete": true,
                                    "can_reply": !is_owner,
                                    "url": c.get("permalink").cloned().unwrap_or(Value::Null),
                                })
                            })
                            .collect();
                        Ok(json!({"comments": comments}))
                    }
                    "instagram" => {
                        // Our handle, so our own comments are not answered
                        // back at ourselves. One cheap profile read.
                        let me = self
                            .get(base, credential, &format!("/{target}"), &[("fields", "username")])
                            .await
                            .ok()
                            .and_then(|v| {
                                v.get("username")
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            });
                        let payload = self
                            .get(
                                base,
                                credential,
                                &format!("/{post_id}/comments"),
                                &[(
                                    "fields",
                                    "id,text,timestamp,username,like_count,replies.limit(10){id,text,timestamp,username,like_count}",
                                ), ("limit", "50")],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        let comments: Vec<Value> = payload
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|c| {
                                let author = c
                                    .get("username")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let is_owner = me.as_deref() == Some(author.as_str());
                                let replies: Vec<Value> = c
                                    .pointer("/replies/data")
                                    .and_then(Value::as_array)
                                    .cloned()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|r| {
                                        let ra = r
                                            .get("username")
                                            .and_then(Value::as_str)
                                            .unwrap_or("");
                                        json!({
                                            "id": r.get("id").and_then(Value::as_str).unwrap_or(""),
                                            "text": r.get("text").and_then(Value::as_str).unwrap_or(""),
                                            "created": r.get("timestamp").cloned().unwrap_or(Value::Null),
                                            "author": Value::String(ra.to_string()),
                                            "is_owner": me.as_deref() == Some(ra),
                                        })
                                    })
                                    .collect();
                                json!({
                                    "id": c.get("id").and_then(Value::as_str).unwrap_or(""),
                                    "text": c.get("text").and_then(Value::as_str).unwrap_or(""),
                                    "created": c.get("timestamp").cloned().unwrap_or(Value::Null),
                                    "author_id": Value::Null,
                                    "author": Value::String(author),
                                    "is_owner": is_owner,
                                    "likes": c.get("like_count").and_then(Value::as_u64).unwrap_or(0),
                                    "reply_count": replies.len() as u64,
                                    "answered_by_us": replies.iter().any(|r| r.get("is_owner").and_then(Value::as_bool) == Some(true)),
                                    "replies": replies,
                                    "replies_complete": true,
                                    "can_reply": !is_owner,
                                    "url": Value::Null,
                                })
                            })
                            .collect();
                        Ok(json!({"comments": comments}))
                    }
                    other => Err(SocialError::InvalidConfig(format!(
                        "meta does not implement post_comments for {other}"
                    ))),
                }
            }
            ReadKind::PostMetrics => {
                let threads_cred;
                let (credential, base) = if account.platform == "threads" {
                    threads_cred = self.threads_credential(account, credential).await?;
                    (&threads_cred, THREADS_BASE)
                } else {
                    (credential, BASE)
                };
                let post_id = query
                    .get("post_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| SocialError::InvalidConfig("post_id required".into()))?;
                let metric = match account.platform.as_str() {
                    "instagram" => "reach,likes,comments,saved,shares",
                    "threads" => "views,likes,replies,reposts,quotes",
                    "facebook" => {
                        // Page post insights need the post to be a Page post;
                        // likes/comments counts come free on the object itself.
                        let post = self
                            .get(
                                base,
                                credential,
                                &format!("/{post_id}"),
                                &[(
                                    "fields",
                                    "likes.summary(true).limit(0),comments.summary(true).limit(0)",
                                )],
                            )
                            .await
                            .map_err(downgrade_permission_error)?;
                        return Ok(json!({
                            "likes": post.pointer("/likes/summary/total_count").cloned().unwrap_or(Value::Null),
                            "comments": post.pointer("/comments/summary/total_count").cloned().unwrap_or(Value::Null),
                            "views": Value::Null,
                            "synced": true,
                        }));
                    }
                    other => {
                        return Err(SocialError::InvalidConfig(format!(
                            "meta does not implement post_metrics for {other}"
                        )))
                    }
                };
                let insights = self
                    .get(
                        base,
                        credential,
                        &format!("/{post_id}/insights"),
                        &[("metric", metric)],
                    )
                    .await
                    .map_err(downgrade_permission_error)?;
                let metric_val = |name: &str| -> Option<u64> {
                    insights
                        .get("data")
                        .and_then(Value::as_array)?
                        .iter()
                        .find(|m| m.get("name").and_then(Value::as_str) == Some(name))
                        .and_then(|m| m.pointer("/values/0/value"))
                        .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
                };
                let comments = metric_val("comments").or_else(|| metric_val("replies"));
                let likes = metric_val("likes");
                let views = metric_val("reach")
                    .or_else(|| metric_val("views"))
                    .or_else(|| metric_val("impressions"));
                Ok(json!({
                    "likes": likes.map(|v| json!(v)).unwrap_or(Value::Null),
                    "comments": comments.map(|v| json!(v)).unwrap_or(Value::Null),
                    "views": views.map(|v| json!(v)).unwrap_or(Value::Null),
                    "synced": true,
                }))
            }
            ReadKind::Search => {
                // Threads keyword search is the only public discovery Meta
                // exposes to us; facebook/instagram page tokens cannot browse.
                if account.platform != "threads" {
                    return Err(SocialError::InvalidConfig(format!(
                        "meta does not implement search for {}",
                        account.platform
                    )));
                }
                let threads_cred = self.threads_credential(account, credential).await?;
                let q = query.get("q").and_then(Value::as_str).unwrap_or("");
                if q.is_empty() {
                    return Err(SocialError::InvalidConfig("search q required".into()));
                }
                let search_type = query
                    .get("search_type")
                    .and_then(Value::as_str)
                    .unwrap_or("RECENT");
                let limit = query
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(25)
                    .clamp(1, 100)
                    .to_string();
                let payload = match self
                    .get(
                        THREADS_BASE,
                        &threads_cred,
                        "/keyword_search",
                        &[
                            ("q", q),
                            ("search_type", search_type),
                            (
                                "fields",
                                "id,text,media_type,permalink,timestamp,username,has_replies,is_quote_post,is_reply",
                            ),
                            ("limit", limit.as_str()),
                        ],
                    )
                    .await
                {
                    Ok(p) => p,
                    // A missing threads_keyword_search scope is a capability
                    // gap, not a rejected credential — the same token still
                    // posts and replies. Report it as unimplemented so the
                    // caller backs off instead of the fabric halting the
                    // whole account on what looks like an auth failure.
                    Err(SocialError::AuthFailed(m))
                        if m.contains("does not have permission") =>
                    {
                        return Err(SocialError::InvalidConfig(format!(
                            "meta does not implement search for threads: keyword_search scope not granted ({m})"
                        )));
                    }
                    Err(e) => return Err(e),
                };
                let posts: Vec<Value> = payload
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|p| {
                        let at = p.get("timestamp").and_then(Value::as_str)?;
                        Some(json!({
                            "id": p.get("id").and_then(Value::as_str).unwrap_or(""),
                            "text": p.get("text").and_then(Value::as_str).unwrap_or(""),
                            "created_at": at.replacen("+0000", "+00:00", 1),
                            "author": p.get("username").cloned().unwrap_or(Value::Null),
                            "url": p.get("permalink").cloned().unwrap_or(Value::Null),
                            "is_reply": p.get("is_reply").and_then(Value::as_bool).unwrap_or(false),
                            "has_replies": p.get("has_replies").and_then(Value::as_bool).unwrap_or(false),
                        }))
                    })
                    .collect();
                Ok(json!({"posts": posts}))
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "meta does not implement {kind:?}"
            ))),
        }
    }

    /// Comment/like acts on our own posts. Facebook replies attach to a
    /// comment id (or the post when there is none); Threads replies go through
    /// `reply_to_id` on the media-create edge and need the
    /// `threads_manage_replies` permission — a missing scope is a config fact,
    /// never a halt.
    async fn act(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        kind: ActKind,
        payload: Value,
    ) -> SocialResult<Value> {
        let threads_cred;
        let (credential, base) = if account.platform == "threads" {
            threads_cred = self.threads_credential(account, credential).await?;
            (&threads_cred, THREADS_BASE)
        } else {
            (credential, BASE)
        };
        let target = Self::target_id(account, credential)?.to_string();
        let post_id = payload
            .get("post_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let comment_id = payload
            .get("comment_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let message = payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match (account.platform.as_str(), kind) {
            ("facebook", ActKind::Reply) => {
                if message.is_empty() {
                    return Err(SocialError::InvalidConfig("message required".into()));
                }
                // Reply under the comment when we have one, else comment on
                // the post itself.
                let edge = if comment_id.is_empty() { &post_id } else { &comment_id };
                if edge.is_empty() {
                    return Err(SocialError::InvalidConfig("post_id or comment_id required".into()));
                }
                let out = self
                    .post_form(
                        base,
                        credential,
                        &format!("/{edge}/comments"),
                        vec![("message".into(), message)],
                    )
                    .await?;
                Ok(json!({
                    "ok": true,
                    "comment_id": out.get("id").cloned().unwrap_or(Value::Null),
                }))
            }
            ("facebook", ActKind::LikeComment) => {
                if comment_id.is_empty() {
                    return Err(SocialError::InvalidConfig("comment_id required".into()));
                }
                self.post_form(base, credential, &format!("/{comment_id}/likes"), vec![])
                    .await?;
                Ok(json!({"ok": true, "liked": true}))
            }
            ("facebook", ActKind::LikePost) => {
                if post_id.is_empty() {
                    return Err(SocialError::InvalidConfig("post_id required".into()));
                }
                self.post_form(base, credential, &format!("/{post_id}/likes"), vec![])
                    .await?;
                Ok(json!({"ok": true, "liked": true}))
            }
            ("facebook", ActKind::Comment) => {
                let content = payload
                    .get("content")
                    .or_else(|| payload.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if content.is_empty() || post_id.is_empty() {
                    return Err(SocialError::InvalidConfig(
                        "post_id and content required".into(),
                    ));
                }
                let out = self
                    .post_form(
                        base,
                        credential,
                        &format!("/{post_id}/comments"),
                        vec![("message".into(), content)],
                    )
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({
                    "ok": true,
                    "comment_id": out.get("id").cloned().unwrap_or(Value::Null),
                }))
            }
            ("threads", ActKind::Comment) => {
                let content = payload
                    .get("content")
                    .or_else(|| payload.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if content.is_empty() || post_id.is_empty() {
                    return Err(SocialError::InvalidConfig(
                        "post_id and content required".into(),
                    ));
                }
                let out = self
                    .post_form(
                        base,
                        credential,
                        &format!("/{target}/threads"),
                        vec![
                            ("media_type".into(), "TEXT".into()),
                            ("text".into(), content),
                            ("reply_to_id".into(), post_id.clone()),
                        ],
                    )
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({
                    "ok": true,
                    "comment_id": out.get("id").cloned().unwrap_or(Value::Null),
                }))
            }
            ("threads", ActKind::Reply) => {
                if message.is_empty() {
                    return Err(SocialError::InvalidConfig("message required".into()));
                }
                let parent = if comment_id.is_empty() { &post_id } else { &comment_id };
                if parent.is_empty() {
                    return Err(SocialError::InvalidConfig("post_id or comment_id required".into()));
                }
                let out = self
                    .post_form(
                        base,
                        credential,
                        &format!("/{target}/threads"),
                        vec![
                            ("media_type".into(), "TEXT".into()),
                            ("text".into(), message),
                            ("reply_to_id".into(), parent.clone()),
                        ],
                    )
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({
                    "ok": true,
                    "comment_id": out.get("id").cloned().unwrap_or(Value::Null),
                }))
            }
            ("instagram", ActKind::Reply) => {
                if message.is_empty() {
                    return Err(SocialError::InvalidConfig("message required".into()));
                }
                // Reply under the comment when we have one, else comment on
                // the media itself.
                let edge = if comment_id.is_empty() { &post_id } else { &comment_id };
                if edge.is_empty() {
                    return Err(SocialError::InvalidConfig("post_id or comment_id required".into()));
                }
                let path = if comment_id.is_empty() {
                    format!("/{edge}/comments")
                } else {
                    format!("/{edge}/replies")
                };
                let out = self
                    .post_form(base, credential, &path, vec![("message".into(), message)])
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({
                    "ok": true,
                    "comment_id": out.get("id").cloned().unwrap_or(Value::Null),
                }))
            }
            ("instagram", ActKind::Comment) => {
                let content = payload
                    .get("content")
                    .or_else(|| payload.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if content.is_empty() || post_id.is_empty() {
                    return Err(SocialError::InvalidConfig(
                        "post_id and content required".into(),
                    ));
                }
                let out = self
                    .post_form(
                        base,
                        credential,
                        &format!("/{post_id}/comments"),
                        vec![("message".into(), content)],
                    )
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({
                    "ok": true,
                    "comment_id": out.get("id").cloned().unwrap_or(Value::Null),
                }))
            }
            ("instagram", ActKind::LikeComment) => {
                if comment_id.is_empty() {
                    return Err(SocialError::InvalidConfig("comment_id required".into()));
                }
                self.post_form(base, credential, &format!("/{comment_id}/likes"), vec![])
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({"ok": true, "liked": true}))
            }
            ("instagram", ActKind::DeleteOwn)
            | ("threads", ActKind::DeleteOwn)
            | ("facebook", ActKind::DeleteOwn) => {
                if post_id.is_empty() {
                    return Err(SocialError::InvalidConfig("post_id required".into()));
                }
                self.del(base, credential, &format!("/{post_id}"))
                    .await
                    .map_err(downgrade_permission_error)?;
                Ok(json!({"ok": true, "deleted": true}))
            }
            (platform, kind) => Err(SocialError::InvalidConfig(format!(
                "meta does not implement {kind:?} for {platform}"
            ))),
        }
    }

    fn classify_error(&self, status: u16, body: &str) -> Option<SocialError> {
        // Best-effort: bodies are JSON {"error":{"code":N,...}} — extract the
        // numeric code when present, else fall through to status rules.
        let code = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v.pointer("/error/code").and_then(Value::as_i64));
        let msg: String = body.chars().take(200).collect();
        Some(Self::classify(status, code, &msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MediaItem;

    fn content(source: Option<(MediaSource, &str)>) -> PostContent {
        PostContent {
            text: "t".into(),
            media: source
                .into_iter()
                .map(|(source, mime)| MediaItem {
                    source,
                    mime: Some(mime.into()),
                    alt_text: None,
                })
                .collect(),
            settings: Value::Null,
        }
    }

    #[test]
    fn meta_takes_text_and_public_images_but_not_video_or_files() {
        let provider = MetaProvider::new();
        let url = || MediaSource::Url { url: "https://example.com/a".into() };
        let path = || MediaSource::Path { path: "/tmp/a".into() };
        assert!(provider.accepts(&content(None)));
        assert!(provider.accepts(&content(Some((url(), "image/png")))));
        assert!(!provider.accepts(&content(Some((url(), "video/mp4")))));
        assert!(!provider.accepts(&content(Some((path(), "image/png")))));
    }
}

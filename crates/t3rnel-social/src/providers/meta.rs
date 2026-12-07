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
use crate::types::{ReadKind, SocialAccount};

const BASE: &str = "https://graph.facebook.com/v21.0";
const THREADS_BASE: &str = "https://graph.threads.net";
/// Refresh a Threads long-lived token once it has less than this long to live.
const THREADS_REFRESH_WITHIN_SECS: i64 = 14 * 24 * 3600;
/// Meta only refreshes tokens at least this old.
const THREADS_MIN_REFRESH_AGE_SECS: i64 = 24 * 3600;
/// Per-post insights calls are one request each; cap the fan-out.
const THREADS_INSIGHTS_POSTS: usize = 30;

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
        _query: Value,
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
                Ok(out)
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "meta does not implement {kind:?}"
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

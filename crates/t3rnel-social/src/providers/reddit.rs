// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Reddit transport — OAuth API at `https://oauth.reddit.com`.
//!
//! Auth: script-app credentials in credential fields — `client_id`,
//! `client_secret` (falls back to `credential.secret`), and either
//! `refresh_token` or `username`+`password` for the token grant. Access
//! tokens are cached in-process until shortly before expiry.
//!
//! `credential_fields` / fields: `subreddit` (default target when the
//! publish request doesn't name one), `client_id`, `client_secret`,
//! `username`, `password`, `refresh_token`.
//!
//! Posts are self-posts (`kind=self`): title + text body. Reddit caps
//! titles at 300 chars and self-post bodies at ~40k — longer content is
//! rejected by the platform, which surfaces as a normal failure.

use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{SocialError, SocialResult};
use crate::provider::{
    Credential, PendingProgress, PostContent, PostResult, PublishOutcome, SocialProvider,
};
use crate::types::{ReadKind, SocialAccount};

const API: &str = "https://oauth.reddit.com";
const TOKEN_URL: &str = "https://www.reddit.com/api/v1/access_token";
const USER_AGENT: &str = "t3rnel-social/0.1 (by /u/t3rnel)";

/// Platforms this transport covers.
pub const PLATFORMS: &[&str] = &["reddit"];

pub struct RedditProvider {
    client: reqwest::Client,
    /// (token, acquired_at, expires_in_secs) — shared across calls.
    token_cache: Mutex<Option<(String, Instant, u64)>>,
}

impl RedditProvider {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
            token_cache: Mutex::new(None),
        }
    }

    fn field<'a>(credential: &'a Credential, account: &'a SocialAccount, key: &str) -> Option<&'a str> {
        credential
            .field(key)
            .or_else(|| account.credential_fields.get(key).map(String::as_str))
    }

    /// Exchange credentials for an access token, cached until ~1 min before expiry.
    async fn access_token(&self, credential: &Credential, account: &SocialAccount) -> SocialResult<String> {
        {
            let cache = self.token_cache.lock().unwrap();
            if let Some((token, at, ttl)) = cache.as_ref() {
                if at.elapsed() < Duration::from_secs(ttl.saturating_sub(60)) {
                    return Ok(token.clone());
                }
            }
        }
        let client_id = Self::field(credential, account, "client_id")
            .ok_or_else(|| SocialError::MissingCredential("reddit".into(), "client_id".into()))?;
        let client_secret = Self::field(credential, account, "client_secret")
            .unwrap_or_else(|| credential.secret.as_str());
        let form = if let Some(rt) = Self::field(credential, account, "refresh_token") {
            vec![
                ("grant_type".to_string(), "refresh_token".to_string()),
                ("refresh_token".to_string(), rt.to_string()),
            ]
        } else {
            let username = Self::field(credential, account, "username").ok_or_else(|| {
                SocialError::MissingCredential("reddit".into(), "username".into())
            })?;
            let password = Self::field(credential, account, "password").ok_or_else(|| {
                SocialError::MissingCredential("reddit".into(), "password".into())
            })?;
            vec![
                ("grant_type".to_string(), "password".to_string()),
                ("username".to_string(), username.to_string()),
                ("password".to_string(), password.to_string()),
            ]
        };
        let response = self
            .client
            .post(TOKEN_URL)
            .basic_auth(client_id, Some(client_secret))
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .form(&form)
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(SocialError::AuthFailed(format!(
                "reddit token HTTP {status}: {}",
                body.to_string().chars().take(200).collect::<String>()
            )));
        }
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SocialError::AuthFailed(format!("reddit token response lacks access_token: {body}"))
            })?
            .to_string();
        let ttl = body.get("expires_in").and_then(Value::as_u64).unwrap_or(3600);
        *self.token_cache.lock().unwrap() = Some((token.clone(), Instant::now(), ttl));
        Ok(token)
    }

    async fn api(
        &self,
        credential: &Credential,
        account: &SocialAccount,
        method: reqwest::Method,
        path: &str,
        form: Option<Vec<(String, String)>>,
    ) -> SocialResult<Value> {
        let token = self.access_token(credential, account).await?;
        let mut req = self
            .client
            .request(method, format!("{API}{path}"))
            .bearer_auth(token)
            .header(reqwest::header::USER_AGENT, USER_AGENT);
        if let Some(fields) = form {
            req = req.form(&fields);
        }
        let response = req.send().await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            // Reddit wraps API errors in-band too.
            if body.get("json").and_then(|j| j.pointer("/errors")).is_some_and(|e| {
                e.as_array().is_some_and(|a| !a.is_empty())
            }) {
                return Err(SocialError::PlatformError(format!(
                    "reddit {path} error: {body}"
                )));
            }
            return Ok(body);
        }
        let message = body
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        if status.as_u16() == 429 {
            return Err(SocialError::RateLimited(60));
        }
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Err(SocialError::AuthFailed(format!(
                "reddit HTTP {status}: {message}"
            )));
        }
        Err(SocialError::PlatformError(format!(
            "reddit {path} HTTP {status}: {message}"
        )))
    }
}

impl Default for RedditProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SocialProvider for RedditProvider {
    fn identifier(&self) -> &'static str {
        "reddit"
    }

    fn platforms(&self) -> &'static [&'static str] {
        PLATFORMS
    }

    fn credential_fields(&self) -> &'static [&'static str] {
        &["client_id", "client_secret", "username", "password", "refresh_token", "subreddit"]
    }

    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome> {
        if !content.media.is_empty() {
            return Err(SocialError::InvalidConfig(
                "reddit transport posts text self-posts only".into(),
            ));
        }
        let subreddit = content
            .settings
            .get("subreddit")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| Self::field(credential, account, "subreddit").map(str::to_string))
            .ok_or_else(|| {
                SocialError::InvalidConfig(format!(
                    "reddit {} needs a subreddit (content.settings.subreddit or credential field)",
                    account.id
                ))
            })?;
        let title = content
            .settings
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(&content.text)
            .chars()
            .take(300)
            .collect::<String>();
        let body = self
            .api(
                credential,
                account,
                reqwest::Method::POST,
                "/api/submit",
                Some(vec![
                    ("sr".into(), subreddit),
                    ("title".into(), title),
                    ("text".into(), content.text.clone()),
                    ("kind".into(), "self".into()),
                    ("api_type".into(), "json".into()),
                    ("resubmit".into(), "true".into()),
                ]),
            )
            .await?;
        let data = body.pointer("/json/data").cloned().unwrap_or(body.clone());
        let name = data.get("name").and_then(Value::as_str).unwrap_or_default().to_string();
        let url_path = data.get("url").and_then(Value::as_str).unwrap_or_default().to_string();
        Ok(PublishOutcome::Published(PostResult {
            platform_post_id: name.clone(),
            platform_url: if url_path.starts_with("http") {
                url_path
            } else {
                format!("https://www.reddit.com{url_path}")
            },
            metadata: data,
        }))
    }

    async fn check_progress(
        &self,
        _account: &SocialAccount,
        _credential: &Credential,
        _pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        Err(SocialError::InvalidConfig(
            "reddit publishes synchronously; nothing to check".into(),
        ))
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
                let subreddit = query
                    .get("subreddit")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| Self::field(credential, account, "subreddit").map(str::to_string))
                    .ok_or_else(|| {
                        SocialError::InvalidConfig(
                            "reddit RecentPosts needs subreddit (query or credential field)".into(),
                        )
                    })?;
                let payload = self
                    .api(
                        credential,
                        account,
                        reqwest::Method::GET,
                        &format!("/r/{subreddit}/new.json?limit=50&raw_json=1"),
                        None,
                    )
                    .await?;
                let posts = payload
                    .pointer("/data/children")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|c| {
                        let d = c.get("data")?;
                        let created = d.get("created_utc").and_then(Value::as_f64)?;
                        let at = chrono::DateTime::from_timestamp(created as i64, 0)?
                            .to_rfc3339();
                        Some(json!({
                            "text": format!("{}\n\n{}",
                                d.get("title").and_then(Value::as_str).unwrap_or(""),
                                d.get("selftext").and_then(Value::as_str).unwrap_or("")),
                            "created_at": at,
                            "comments": d.get("num_comments").and_then(Value::as_u64),
                            "upvotes": d.get("score").and_then(Value::as_u64),
                        }))
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"posts": posts}))
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "reddit does not implement {kind:?}"
            ))),
        }
    }

    fn classify_error(&self, status: u16, body: &str) -> Option<SocialError> {
        if status == 429 {
            return Some(SocialError::RateLimited(60));
        }
        if status == 401 || status == 403 {
            return Some(SocialError::AuthFailed(format!(
                "reddit auth HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            )));
        }
        None
    }
}

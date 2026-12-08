// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Typefully transport — REST API v2 at `https://api.typefully.com`.
//!
//! Auth: `Authorization: Bearer <TYPEFULLY_API_KEY>`.
//! Scope: `social_set_id` — carried in `credential.fields["social_set_id"]`;
//! when absent the provider lists social sets and picks the first enabled
//! one (single-set accounts are the norm).
//!
//! `POST /v2/social-sets/{id}/drafts` creates a draft that can publish
//! immediately (`publish_at: "now"`), schedule, or stay a draft. Media posts
//! are refused until the media-upload endpoint is ported — a post silently
//! missing its image is worse than a refused one.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::{SocialError, SocialResult};
use crate::provider::{
    Credential, PendingProgress, PostContent, PostResult, PublishOutcome, SocialProvider,
};
use crate::types::{ReadKind, SocialAccount};

const BASE: &str = "https://api.typefully.com";

/// Platforms Typefully publishes to (v2).
pub const PLATFORMS: &[&str] = &["x", "linkedin", "threads", "bluesky", "mastodon"];

pub struct TypefullyProvider {
    client: reqwest::Client,
}

impl TypefullyProvider {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    fn auth(credential: &Credential) -> String {
        format!("Bearer {}", credential.secret.as_str())
    }

    async fn request(
        &self,
        credential: &Credential,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> SocialResult<Value> {
        let mut req = self
            .client
            .request(method, format!("{BASE}{path}"))
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential))
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body {
            req = req.json(&body);
        }
        let response = req.send().await?;
        let status = response.status();
        let payload: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let message = payload
                .get("message")
                .or_else(|| payload.get("error"))
                .and_then(|v| v.as_str().map(str::to_string).or_else(|| Some(v.to_string())))
                .unwrap_or_else(|| payload.to_string().chars().take(300).collect());
            if status.as_u16() == 429 {
                return Err(SocialError::RateLimited(60));
            }
            // Plan/quota exhaustion is provider-scoped — the account is fine,
            // Typefully just cannot serve until the allowance resets. As a
            // PlatformError the "Payment Required" wording earns the whole
            // account a hard halt; ProviderUnavailable fails over instead.
            if status.as_u16() == 402 || message.contains("MONETIZATION_ERROR") {
                return Err(SocialError::ProviderUnavailable(format!(
                    "typefully quota/plan exhausted HTTP {status}: {message}"
                )));
            }
            if status.as_u16() == 401
                || (status.as_u16() == 403 && !Self::is_policy_rejection(&message))
            {
                return Err(SocialError::AuthFailed(format!(
                    "typefully HTTP {status}: {message}"
                )));
            }
            return Err(SocialError::PlatformError(format!(
                "typefully {path} HTTP {status}: {message}"
            )));
        }
        Ok(payload)
    }

    /// X-side policy rejections arrive as 403 FORBIDDEN but are content
    /// verdicts, not credential failures — treating them as auth errors
    /// hard-halts the whole account.
    fn is_policy_rejection(message: &str) -> bool {
        let m = message.to_lowercase();
        m.contains("not allowed by") || m.contains("policy")
    }

    /// Resolve the social set id: explicit field wins, else first set.
    async fn social_set_id(&self, credential: &Credential) -> SocialResult<String> {
        if let Some(id) = credential.field("social_set_id") {
            return Ok(id.to_string());
        }
        let payload = self
            .request(
                credential,
                reqwest::Method::GET,
                "/v2/social-sets",
                None,
            )
            .await?;
        // Response shape: array or {social_sets:[...]} — accept both.
        let sets = payload
            .as_array()
            .cloned()
            .or_else(|| payload.get("social_sets").and_then(Value::as_array).cloned())
            .or_else(|| payload.get("data").and_then(Value::as_array).cloned())
            .unwrap_or_default();
        sets.first()
            .and_then(|s| s.get("id").or_else(|| s.get("social_set_id")))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                sets.first()
                    .and_then(|s| s.get("id"))
                    .and_then(Value::as_i64)
                    .map(|i| i.to_string())
            })
            .ok_or_else(|| SocialError::AuthFailed("typefully account has no social sets".into()))
    }
}

impl Default for TypefullyProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SocialProvider for TypefullyProvider {
    fn identifier(&self) -> &'static str {
        "typefully"
    }

    fn platforms(&self) -> &'static [&'static str] {
        PLATFORMS
    }

    fn credential_fields(&self) -> &'static [&'static str] {
        &["social_set_id"]
    }

    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome> {
        if !content.media.is_empty() {
            return Err(SocialError::InvalidConfig(
                "typefully media posts need the media-upload endpoint (not yet ported)".into(),
            ));
        }
        let set_id = self.social_set_id(credential).await?;
        let platform_key = account.platform.as_str();

        // publish_at: "now" by default; settings.publish_at (ISO string or
        // "next-free-slot") passes through; settings.draft keeps it a draft.
        let publish_at = if content
            .settings
            .get("draft")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            Value::Null
        } else {
            content
                .settings
                .get("publish_at")
                .cloned()
                .unwrap_or_else(|| json!("now"))
        };

        let mut body = json!({
            "platforms": {
                platform_key: {
                    "enabled": true,
                    "posts": [{ "text": content.text }]
                }
            }
        });
        if !publish_at.is_null() {
            body["publish_at"] = publish_at;
        }

        let payload = self
            .request(
                credential,
                reqwest::Method::POST,
                &format!("/v2/social-sets/{set_id}/drafts"),
                Some(body),
            )
            .await?;

        let draft_id = payload
            .get("id")
            .or_else(|| payload.pointer("/draft/id"))
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|i| i.to_string())))
            .ok_or_else(|| {
                SocialError::PlatformError(format!("typefully draft response lacks id: {payload}"))
            })?;

        // Typefully drafts publish asynchronously even with publish_at:"now".
        Ok(PublishOutcome::Accepted {
            pending_data: json!({"draft_id": draft_id, "social_set_id": set_id}),
        })
    }

    async fn check_progress(
        &self,
        _account: &SocialAccount,
        credential: &Credential,
        pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        let draft_id = pending_data
            .get("draft_id")
            .and_then(Value::as_str)
            .ok_or_else(|| SocialError::InvalidConfig("pending_data lacks draft_id".into()))?;
        let set_id = pending_data
            .get("social_set_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| "0".to_string());
        // GET /v2/social-sets/{set}/drafts/{id} — best-effort status read.
        let payload = self
            .request(
                credential,
                reqwest::Method::GET,
                &format!("/v2/social-sets/{set_id}/drafts/{draft_id}"),
                None,
            )
            .await?;
        let status = payload
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        match status {
            "published" | "published_all" | "sent" => Ok(PendingProgress::Completed(PostResult {
                platform_post_id: draft_id.to_string(),
                platform_url: payload
                    .get("public_url")
                    .or_else(|| payload.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                metadata: payload,
            })),
            "failed" | "error" => Err(SocialError::PlatformError(format!(
                "typefully draft {draft_id} failed: {payload}"
            ))),
            // draft/scheduled/publishing/partially_published
            _ => Ok(PendingProgress::Pending { pending_data }),
        }
    }

    async fn read(
        &self,
        _account: &SocialAccount,
        credential: &Credential,
        kind: ReadKind,
        _query: Value,
    ) -> SocialResult<Value> {
        match kind {
            ReadKind::AccountStatus => {
                let set_id = self.social_set_id(credential).await?;
                let payload = self
                    .request(
                        credential,
                        reqwest::Method::GET,
                        &format!("/v2/social-sets/{set_id}"),
                        None,
                    )
                    .await?;
                Ok(json!({"social_set": payload}))
            }
            ReadKind::RecentPosts => {
                // Published drafts are the public-API view of post history:
                // text lives in `preview`, the X publish time in
                // `x_post_published_at`/`published_at`. The per-post analytics
                // endpoint is plan-gated, so engagement stays absent until the
                // account's plan exposes it — the digest then shows counts only.
                let set_id = self.social_set_id(credential).await?;
                let payload = self
                    .request(
                        credential,
                        reqwest::Method::GET,
                        &format!(
                            "/v2/social-sets/{set_id}/drafts?status=published&limit=50"
                        ),
                        None,
                    )
                    .await?;
                let posts = payload
                    .get("results")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|d| {
                        let at = d
                            .get("x_post_published_at")
                            .or_else(|| d.get("published_at"))
                            .and_then(Value::as_str)?;
                        Some(json!({
                            "text": d.get("preview").and_then(Value::as_str).unwrap_or(""),
                            "created_at": at,
                        }))
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"posts": posts}))
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "typefully does not implement {kind:?}"
            ))),
        }
    }

    fn classify_error(&self, status: u16, body: &str) -> Option<SocialError> {
        if status == 429 {
            return Some(SocialError::RateLimited(60));
        }
        // Plan/quota exhaustion is provider-scoped — the X account is fine,
        // Typefully just cannot serve until the allowance resets or the plan
        // is upgraded. `ProviderUnavailable` fails over to the next provider
        // (Upload-Post) without halting the account; a PlatformError carrying
        // "payment required" would earn a hard halt and stop the chain.
        if status == 402 || body.contains("MONETIZATION_ERROR") {
            return Some(SocialError::ProviderUnavailable(format!(
                "typefully quota/plan exhausted (HTTP {status}): {}",
                body.chars().take(300).collect::<String>()
            )));
        }
        if status == 401
            || (status == 403 && !Self::is_policy_rejection(body))
        {
            return Some(SocialError::AuthFailed(format!(
                "typefully auth HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            )));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_policy_403_is_not_an_auth_failure() {
        let body = r#"{"code":"FORBIDDEN","message":"This is not allowed by X policy. Direct publishing of X drafts containing URLs is blocked."}"#;
        assert!(TypefullyProvider::is_policy_rejection(body));
        assert!(!TypefullyProvider::is_policy_rejection("invalid or expired token"));
        assert!(!TypefullyProvider::is_policy_rejection("forbidden"));
    }

    #[test]
    fn quota_402_is_provider_unavailable_not_a_platform_error() {
        let p = TypefullyProvider::new();
        let body = r#"{"code":"MONETIZATION_ERROR","message":"Upgrade to publish more than 10 posts per month"}"#;
        match p.classify_error(402, body) {
            Some(SocialError::ProviderUnavailable(m)) => {
                assert!(m.contains("quota"), "{m}");
            }
            other => panic!("expected ProviderUnavailable, got {other:?}"),
        }
        // The wording alone must trigger it even if the status differs.
        assert!(matches!(
            p.classify_error(400, body),
            Some(SocialError::ProviderUnavailable(_))
        ));
        // A genuine auth failure is untouched.
        assert!(matches!(
            p.classify_error(401, "bad key"),
            Some(SocialError::AuthFailed(_))
        ));
    }
}

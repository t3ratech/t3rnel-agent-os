// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Buffer transport — GraphQL API at `https://api.buffer.com`.
//!
//! Auth: `Authorization: Bearer <BUFFER_API_KEY>` (generic env name).
//! Resolution order for channel: `credential.fields["channel_id"]` →
//! `organization_id` + `channels` query matched on service + label →
//! first channel matching the platform's Buffer service name.
//!
//! Buffer posts are scheduled objects: `createPost` returns a post id whose
//! lifecycle (`scheduled → sent → error`) is polled via `post(input:{id})`.
//! The fabric's three-phase contract maps cleanly: publish returns
//! `Accepted`, `check_progress` polls until `sent`.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::{SocialError, SocialResult};
use crate::provider::{
    Credential, PendingProgress, PostContent, PostResult, PublishOutcome, SocialProvider,
};
use crate::types::{ReadKind, SocialAccount};

const ENDPOINT: &str = "https://api.buffer.com";

/// Platforms Buffer channels can represent (its `service` names).
pub const PLATFORMS: &[&str] = &[
    "x",
    "twitter",
    "instagram",
    "facebook",
    "linkedin",
    "threads",
    "tiktok",
    "youtube",
    "pinterest",
    "bluesky",
    "mastodon",
];

/// Map a Buffer failure onto a typed error. Plan/quota exhaustion is
/// provider-scoped — the account is fine, Buffer just cannot serve until the
/// allowance resets — so it becomes `ProviderUnavailable`, which the fabric
/// fails over on (to Typefully/Upload-Post) without halting the account.
/// `RateLimited` would be wrong here: it earns the whole account a cooling
/// halt and blocks the failover too.
fn buffer_error(status: u16, body: &str) -> SocialError {
    let lower = body.to_lowercase();
    let quotaish = [
        "quota",
        "credit",
        "plan limit",
        "plan's limit",
        "upgrade",
        "insufficient",
        "exceeded",
        "payment",
        "subscription",
    ]
    .iter()
    .any(|w| lower.contains(w));
    if quotaish || status == 402 {
        return SocialError::ProviderUnavailable(format!(
            "buffer quota/plan exhausted (HTTP {status}): {}",
            body.chars().take(300).collect::<String>()
        ));
    }
    if status != 200 {
        SocialError::PlatformError(format!(
            "buffer HTTP {status}: {}",
            body.chars().take(300).collect::<String>()
        ))
    } else {
        SocialError::PlatformError(format!(
            "buffer graphql: {}",
            body.chars().take(300).collect::<String>()
        ))
    }
}

/// Escape a Rust string into a GraphQL string literal.
fn gql_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Map a fabric platform name to Buffer's `service` value.
fn buffer_service(platform: &str) -> &str {
    match platform {
        "x" => "twitter",
        other => other,
    }
}

pub struct BufferProvider {
    client: reqwest::Client,
}

impl BufferProvider {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    async fn graphql(
        &self,
        credential: &Credential,
        query: &str,
    ) -> SocialResult<Value> {
        let response = self
            .client
            .post(ENDPOINT)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", credential.secret.as_str()),
            )
            .json(&json!({"query": query}))
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(buffer_error(status.as_u16(), &body.to_string()));
        }
        if let Some(errors) = body.get("errors").and_then(Value::as_array) {
            if !errors.is_empty() {
                let message = errors[0]
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("graphql error");
                return Err(buffer_error(200, message));
            }
        }
        Ok(body.get("data").cloned().unwrap_or(Value::Null))
    }

    /// First organization id on the account.
    async fn organization_id(&self, credential: &Credential) -> SocialResult<String> {
        if let Some(id) = credential.field("organization_id") {
            return Ok(id.to_string());
        }
        let data = self
            .graphql(
                credential,
                "query { account { organizations { id name } } }",
            )
            .await?;
        data.pointer("/account/organizations/0/id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| SocialError::AuthFailed("buffer account has no organizations".into()))
    }

    /// Resolve the channel for (platform, account label).
    async fn channel_id(
        &self,
        credential: &Credential,
        account: &SocialAccount,
    ) -> SocialResult<String> {
        if let Some(id) = credential.field("channel_id") {
            return Ok(id.to_string());
        }
        let org = self.organization_id(credential).await?;
        let query = format!(
            r#"query {{ channels(input: {{ organizationId: "{org}" }}) {{ id name displayName service }} }}"#
        );
        let data = self.graphql(credential, &query).await?;
        let channels = data
            .get("channels")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let service = buffer_service(&account.platform);
        let mut fallback: Option<String> = None;
        for channel in &channels {
            if channel.get("service").and_then(Value::as_str) != Some(service) {
                continue;
            }
            let id = channel.get("id").and_then(Value::as_str).unwrap_or_default();
            if id.is_empty() {
                continue;
            }
            if let Some(label) = &account.label {
                let name = channel.get("name").and_then(Value::as_str).unwrap_or_default();
                let display = channel
                    .get("displayName")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if label == name || label == display {
                    return Ok(id.to_string());
                }
            }
            if fallback.is_none() {
                fallback = Some(id.to_string());
            }
        }
        fallback.ok_or_else(|| {
            SocialError::AuthFailed(format!(
                "no {} channel on this Buffer organisation",
                account.platform
            ))
        })
    }

    /// `post(input:{id})` status → PendingProgress.
    async fn post_progress(
        &self,
        credential: &Credential,
        post_id: &str,
    ) -> SocialResult<PendingProgress> {
        let query = format!(
            r#"query {{ post(input: {{ id: "{post_id}" }}) {{ id status dueAt channelId text }} }}"#
        );
        let data = self.graphql(credential, &query).await?;
        let post = data.get("post").cloned().unwrap_or(Value::Null);
        if post.is_null() {
            return Err(SocialError::NotFound(format!("buffer post {post_id}")));
        }
        match post.get("status").and_then(Value::as_str).unwrap_or("unknown") {
            "sent" => Ok(PendingProgress::Completed(PostResult {
                platform_post_id: post_id.to_string(),
                platform_url: String::new(), // Buffer does not expose the public URL here.
                metadata: post,
            })),
            "error" => Err(SocialError::PlatformError(format!(
                "buffer post {post_id} errored: {}",
                post.to_string().chars().take(300).collect::<String>()
            ))),
            // scheduled / sending / needs_approval / etc.
            _ => Ok(PendingProgress::Pending {
                pending_data: json!({"post_id": post_id}),
            }),
        }
    }
}

impl Default for BufferProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SocialProvider for BufferProvider {
    fn identifier(&self) -> &'static str {
        "buffer"
    }

    fn platforms(&self) -> &'static [&'static str] {
        PLATFORMS
    }

    fn credential_fields(&self) -> &'static [&'static str] {
        &["channel_id", "organization_id"]
    }

    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome> {
        if !content.media.is_empty() {
            return Err(SocialError::InvalidConfig(
                "buffer provider does not attach media yet; route media posts via zernio".into(),
            ));
        }
        let channel_id = self.channel_id(credential, account).await?;

        // Mode: shareNow | addToQueue | customScheduled (settings.mode /
        // settings.due_at). Default addToQueue — Buffer owns the cadence.
        let mode = content
            .settings
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("addToQueue");
        let due_at = content.settings.get("due_at").and_then(Value::as_str);

        let channel = gql_str(&channel_id);
        let text = gql_str(&content.text);
        let mode_gql = match mode {
            "customScheduled" => {
                let due = due_at
                    .map(gql_str)
                    .ok_or_else(|| SocialError::InvalidConfig("customScheduled needs settings.due_at".into()))?;
                format!(r#"mode: customScheduled, dueAt: {due}"#)
            }
            "shareNow" => "mode: shareNow".to_string(),
            _ => "mode: addToQueue".to_string(),
        };

        let mutation = format!(
            r#"mutation {{ createPost(input: {{ text: {text}, channelId: {channel}, schedulingType: automatic, {mode_gql} }}) {{ ... on PostActionSuccess {{ post {{ id status dueAt }} }} ... on MutationError {{ message }} }} }}"#
        );
        let data = self.graphql(credential, &mutation).await?;
        let result = data.get("createPost").cloned().unwrap_or(Value::Null);

        if let Some(message) = result.get("message").and_then(Value::as_str) {
            return Err(SocialError::PlatformError(format!("buffer: {message}")));
        }
        let post = result.get("post").cloned().unwrap_or(Value::Null);
        let post_id = post
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| SocialError::PlatformError("buffer createPost returned no post id".into()))?;

        // Buffer posts are always asynchronous objects — even shareNow goes
        // through the queue lifecycle. Return Accepted and let the caller poll.
        Ok(PublishOutcome::Accepted {
            pending_data: json!({"post_id": post_id}),
        })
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
        self.post_progress(credential, post_id).await
    }

    async fn finalize(
        &self,
        _account: &SocialAccount,
        _credential: &Credential,
        pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        // Buffer needs no finalize step; progress Completed carries the result.
        Ok(PendingProgress::Pending { pending_data })
    }

    async fn read(
        &self,
        _account: &SocialAccount,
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
                let gql = format!(
                    r#"query {{ post(input: {{ id: "{post_id}" }}) {{ id status dueAt sentAt channelId text }} }}"#
                );
                let data = self.graphql(credential, &gql).await?;
                Ok(data.get("post").cloned().unwrap_or(Value::Null))
            }
            ReadKind::AccountStatus => {
                let org = self.organization_id(credential).await?;
                let gql = format!(
                    r#"query {{ channels(input: {{ organizationId: "{org}" }}) {{ id name displayName service isQueuePaused }} }}"#
                );
                let data = self.graphql(credential, &gql).await?;
                Ok(json!({"channels": data.get("channels").cloned().unwrap_or(Value::Null)}))
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "buffer does not implement {kind:?}"
            ))),
        }
    }

    fn classify_error(&self, _status: u16, _body: &str) -> Option<SocialError> {
        // Buffer surfaces errors in the GraphQL body, handled in graphql().
        None
    }
}

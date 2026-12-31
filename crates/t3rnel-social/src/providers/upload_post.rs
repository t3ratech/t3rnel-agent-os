// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Upload-Post transport — `https://api.upload-post.com/api`.
//!
//! Auth header is `Apikey <UPLOAD_POST_API_KEY>` (not Bearer).
//! Three endpoints by media shape: `/upload_text` (text), `/upload_photos`
//! (images), `/upload` (video). All take `user` (the Upload-Post *profile*
//! name — e.g. "T3rnel", NOT the social handle; the API 400s on handles)
//! and `platform[]` and title/description; `async_upload=true` makes
//! every post return a request id polled via the upload-status endpoint.
//!
//! `user` comes from `credential.fields["user"]`, falling back to
//! `account.label`.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::{SocialError, SocialResult};
use crate::net_guard;
use crate::provider::{
    Credential, MediaItem, MediaSource, PendingProgress, PostContent, PostResult, PublishOutcome,
    SocialProvider,
};
use crate::types::{ActKind, ReadKind, SocialAccount};

const BASE: &str = "https://api.upload-post.com/api";

/// Platforms upload-post's text/photo/video endpoints cover.
pub const PLATFORMS: &[&str] = &[
    "x",
    "twitter",
    "linkedin",
    "facebook",
    "instagram",
    "threads",
    "tiktok",
    "youtube",
    "pinterest",
    "bluesky",
    "mastodon",
    "reddit",
];

pub struct UploadPostProvider {
    client: reqwest::Client,
}

impl UploadPostProvider {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    async fn post_form(
        &self,
        credential: &Credential,
        path: &str,
        fields: Vec<(String, String)>,
        files: Vec<(String, Vec<u8>, String)>,
    ) -> SocialResult<Value> {
        let mut form = reqwest::multipart::Form::new();
        for (k, v) in fields {
            form = form.text(k, v);
        }
        for (field, bytes, filename) in files {
            let part = reqwest::multipart::Part::bytes(bytes)
                .file_name(filename)
                .mime_str("application/octet-stream")
                .unwrap_or_else(|_| reqwest::multipart::Part::bytes(Vec::new()));
            form = form.part(field, part);
        }
        let response = self
            .client
            .post(format!("{}{path}", Self::base(credential)))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Apikey {}", credential.secret.as_str()),
            )
            .multipart(form)
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            if status.as_u16() == 429 {
                return Err(SocialError::RateLimited(60));
            }
            return Err(SocialError::PlatformError(format!(
                "upload-post {path} HTTP {status}: {}",
                body.to_string().chars().take(300).collect::<String>()
            )));
        }
        Ok(body)
    }

    /// The API address: the credential's `base_url` when set, else Upload-Post's.
    fn base(credential: &Credential) -> &str {
        credential.field("base_url").unwrap_or(BASE)
    }

    /// Resolve `user` — the Upload-Post profile name the post goes out as.
    fn user(credential: &Credential, account: &SocialAccount) -> SocialResult<String> {
        credential
            .field("user")
            .map(str::to_string)
            .or_else(|| account.label.clone())
            .ok_or_else(|| {
                SocialError::InvalidConfig(format!(
                    "upload-post needs credential field 'user' (the Upload-Post profile name) for {}",
                    account.id
                ))
            })
    }

    /// Classify media: video → /upload, images → /upload_photos, none → /upload_text.
    fn endpoint_for(content: &PostContent) -> &'static str {
        if content.media.is_empty() {
            "/upload_text"
        } else if content
            .media
            .iter()
            .any(|m| m.mime.as_deref().is_some_and(|mime| mime.starts_with("video")))
        {
            "/upload"
        } else {
            "/upload_photos"
        }
    }

    /// Fetch bytes for a media item: URL (net_guard first), bytes, or path.
    async fn media_bytes(&self, item: &MediaItem) -> SocialResult<(Vec<u8>, String)> {
        match &item.source {
            MediaSource::Bytes { data: b64 } => {
                use base64::Engine;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| SocialError::InvalidMedia(format!("bad base64 media: {e}")))?;
                Ok((bytes, "media.bin".into()))
            }
            MediaSource::Path { path } => {
                let bytes = tokio::fs::read(path)
                    .await
                    .map_err(|e| SocialError::InvalidMedia(format!("cannot read {path}: {e}")))?;
                let name = std::path::Path::new(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "media".into());
                Ok((bytes, name))
            }
            MediaSource::Url { url: raw } => {
                let url = net_guard::guard_url(raw)?;
                let response = self.client.get(url.clone()).send().await?;
                if !response.status().is_success() {
                    return Err(SocialError::InvalidMedia(format!(
                        "media fetch HTTP {}",
                        response.status()
                    )));
                }
                let bytes = response.bytes().await?.to_vec();
                let name = url
                    .path_segments()
                    .and_then(|mut s| s.next_back())
                    .unwrap_or("media")
                    .to_string();
                Ok((bytes, name))
            }
        }
    }

    /// Authenticated JSON request against the REST API (non-multipart).
    async fn request_json(
        &self,
        credential: &Credential,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
    ) -> SocialResult<Value> {
        let mut req = self
            .client
            .request(method, format!("{}{path}", Self::base(credential)))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Apikey {}", credential.secret.as_str()),
            );
        if !query.is_empty() {
            req = req.query(query);
        }
        let response = req.send().await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            if status.as_u16() == 429 {
                return Err(SocialError::RateLimited(60));
            }
            return Err(SocialError::PlatformError(format!(
                "upload-post {path} HTTP {status}: {}",
                body.to_string().chars().take(300).collect::<String>()
            )));
        }
        Ok(body)
    }
}

impl Default for UploadPostProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SocialProvider for UploadPostProvider {
    fn identifier(&self) -> &'static str {
        "upload-post"
    }

    fn platforms(&self) -> &'static [&'static str] {
        PLATFORMS
    }

    fn credential_fields(&self) -> &'static [&'static str] {
        &["user", "base_url"]
    }

    async fn publish(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        content: PostContent,
    ) -> SocialResult<PublishOutcome> {
        let endpoint = Self::endpoint_for(&content);
        let user = Self::user(credential, account)?;

        // platform[] may be repeated; send one field per platform. The
        // account's platform only — multi-platform fan-out is the caller's
        // job (one destination record per account).
        let mut fields = vec![
            ("user".to_string(), user),
            ("platform[]".to_string(), account.platform.clone()),
            ("title".to_string(), content.text.clone()),
            ("async_upload".to_string(), "true".to_string()),
        ];
        if let Some(desc) = content.settings.get("description").and_then(Value::as_str) {
            fields.push(("description".to_string(), desc.to_string()));
        }
        if let Some(scheduled) = content.settings.get("scheduled_date").and_then(Value::as_str) {
            fields.push(("scheduled_date".to_string(), scheduled.to_string()));
        }

        // Media field names differ per endpoint: photos[] vs video.
        let field_name = if endpoint == "/upload_photos" {
            "photos[]"
        } else {
            "video"
        };
        let mut files = Vec::new();
        for item in &content.media {
            let (bytes, name) = self.media_bytes(item).await?;
            files.push((field_name.to_string(), bytes, name));
        }

        let body = self
            .post_form(credential, endpoint, fields, files)
            .await?;

        // Response carries a request/job id used by the status endpoint.
        let request_id = body
            .get("request_id")
            .or_else(|| body.get("id"))
            .or_else(|| body.pointer("/upload/id"))
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|i| i.to_string())))
            .unwrap_or_default();
        if request_id.is_empty() {
            // Synchronous success without an id — treat as published.
            return Ok(PublishOutcome::Published(PostResult {
                platform_post_id: body
                    .get("post_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                platform_url: body
                    .get("url")
                    .or_else(|| body.get("post_url"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                metadata: body,
            }));
        }
        Ok(PublishOutcome::Accepted {
            pending_data: json!({"request_id": request_id}),
        })
    }

    async fn check_progress(
        &self,
        _account: &SocialAccount,
        credential: &Credential,
        pending_data: Value,
    ) -> SocialResult<PendingProgress> {
        let request_id = pending_data
            .get("request_id")
            .and_then(Value::as_str)
            .ok_or_else(|| SocialError::InvalidConfig("pending_data lacks request_id".into()))?;
        // Upload-status endpoint shape: GET /api/upload_status/{id} or
        // /api/status — try the documented status route.
        let response = self
            .client
            .get(format!("{}/upload_status/{request_id}", Self::base(credential)))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Apikey {}", credential.secret.as_str()),
            )
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(SocialError::PlatformError(format!(
                "upload-post status HTTP {status}: {}",
                body.to_string().chars().take(300).collect::<String>()
            )));
        }
        let state = body
            .get("status")
            .or_else(|| body.pointer("/upload/status"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        match state {
            "completed" | "success" | "published" | "sent" => {
                Ok(PendingProgress::Completed(PostResult {
                    platform_post_id: request_id.to_string(),
                    platform_url: body
                        .get("url")
                        .or_else(|| body.get("post_url"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    metadata: body,
                }))
            }
            "failed" | "error" => Err(SocialError::PlatformError(format!(
                "upload-post {request_id} failed: {body}"
            ))),
            _ => Ok(PendingProgress::Pending { pending_data }),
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
            ReadKind::PostStatus => Err(SocialError::InvalidConfig(
                "use check_progress with pending_data.request_id".into(),
            )),
            ReadKind::RecentPosts => {
                let user = Self::user(credential, account)?;
                let platform = account.platform.as_str();
                // Captions/dates come from the media list; engagement lives in
                // the snapshot-cache analytics (no live platform calls, so no
                // per-request platform quota is spent).
                let media = self
                    .request_json(
                        credential,
                        reqwest::Method::GET,
                        "/uploadposts/media",
                        &[
                            ("user", user.clone()),
                            ("platform", platform.to_string()),
                            ("limit", "100".to_string()),
                        ],
                    )
                    .await?;
                let mut items: Vec<(String, Value)> = media
                    .get("uploads")
                    .or_else(|| media.get("posts"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|m| {
                        let id = m
                            .get("id")
                            .or_else(|| m.get("post_id"))
                            .and_then(|v| {
                                v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|i| i.to_string()))
                            })?;
                        Some((id, m))
                    })
                    .collect();
                // Metrics keyed by native post id, from cached snapshots.
                let mut metrics: std::collections::HashMap<String, Value> =
                    std::collections::HashMap::new();
                let analytics = self
                    .request_json(
                        credential,
                        reqwest::Method::GET,
                        "/uploadposts/post-analytics/cached",
                        &[
                            ("user", user.clone()),
                            ("platform", platform.to_string()),
                            ("limit", "200".to_string()),
                        ],
                    )
                    .await;
                if let Ok(ref a) = analytics {
                    for row in a
                        .get("posts")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                    {
                        if let Some(id) = row.get("post_id").and_then(Value::as_str) {
                            metrics.insert(id.to_string(), row.get("metrics").cloned().unwrap_or(Value::Null));
                        }
                    }
                }
                // If the media list is empty, fall back to analytics rows so
                // stats still flow for posts whose captions we cannot see.
                let analytics_value = analytics.ok();
                if items.is_empty() {
                    items = analytics_value
                        .and_then(|a| a.get("posts").and_then(Value::as_array).cloned())
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|row| {
                            let id = row.get("post_id").and_then(Value::as_str)?.to_string();
                            let mut m = row.clone();
                            m["caption"] = Value::Null;
                            m["timestamp"] = row.get("upload_timestamp").cloned().unwrap_or(Value::Null);
                            Some((id, m))
                        })
                        .collect();
                }
                let posts = items
                    .into_iter()
                    .filter_map(|(id, m)| {
                        let text = m
                            .get("caption")
                            .or_else(|| m.get("title"))
                            .or_else(|| m.get("description"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let at = m
                            .get("timestamp")
                            .or_else(|| m.get("created_at"))
                            .or_else(|| m.get("upload_timestamp"))
                            .and_then(Value::as_str)?;
                        let mut out = json!({
                            "text": text,
                            "created_at": at,
                        });
                        if let Some(met) = metrics.get(&id).and_then(Value::as_object) {
                            if let Some(c) = met.get("comments").and_then(Value::as_u64) {
                                out["comments"] = json!(c);
                            }
                            if let Some(l) = met.get("likes").and_then(Value::as_u64) {
                                out["upvotes"] = json!(l);
                            }
                        }
                        Some(out)
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"posts": posts}))
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "upload-post does not implement {kind:?}"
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
            // One status check of the upload, by the request id the publish
            // was accepted with.
            ActKind::Reconcile => {
                let request_id = payload
                    .get("request_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| SocialError::InvalidConfig("request_id required".into()))?;
                let pending = json!({ "request_id": request_id });
                Ok(match self.check_progress(account, credential, pending).await? {
                    PendingProgress::Completed(done) => json!({
                        "request_id": request_id,
                        "live": true,
                        "platform_url": done.platform_url,
                    }),
                    _ => json!({ "request_id": request_id, "live": false }),
                })
            }
            _ => Err(SocialError::InvalidConfig(format!(
                "upload-post does not implement {kind:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answer one request with `body`; returns the base URL and the request seen.
    async fn answer_once(body: Value) -> (String, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let n = socket.read(&mut request).await.unwrap();
            let body = body.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&request[..n]).to_string()
        });
        (base, server)
    }

    fn account() -> SocialAccount {
        serde_json::from_value(json!({"id": "x_one", "platform": "x", "credential_ref": "K"}))
            .expect("account")
    }

    #[tokio::test]
    async fn reconcile_reads_the_upload_status_and_says_whether_the_post_is_live() {
        for (state, live) in [("completed", true), ("processing", false)] {
            let (base, server) =
                answer_once(json!({"status": state, "url": "https://x.example/1"})).await;
            let credential = Credential::new("k").with_field("base_url", base);
            let out = UploadPostProvider::new()
                .act(&account(), &credential, ActKind::Reconcile, json!({"request_id": "r1"}))
                .await
                .unwrap();
            assert_eq!(out["live"], live, "{state}");
            assert!(server.await.unwrap().starts_with("GET /upload_status/r1 "));
        }
    }

    #[tokio::test]
    async fn an_act_it_cannot_do_is_refused_by_name() {
        let credential = Credential::new("k");
        let provider = UploadPostProvider::new();
        for (kind, payload, says) in [
            (ActKind::Reply, json!({}), "does not implement Reply"),
            (ActKind::Reconcile, json!({}), "request_id required"),
        ] {
            let err = provider.act(&account(), &credential, kind, payload).await.unwrap_err();
            assert!(err.to_string().contains(says), "{err}");
        }
    }
}

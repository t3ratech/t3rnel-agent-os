// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Pure-Rust CLI publisher routed strictly through `t3rnel_social::providers::zernio::ZernioProvider`.
//!
//! Operator allowlist (2026-12-28):
//! - Instagram `@t3ratech` (`6a903ff777555aae01009a8f`)
//! - YouTube `@t3ratech` (`6b329d0fc1f48589b2f1f1e3`)
//! Refuses every other platform/account id before any network call.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::json;
use t3rnel_social::provider::{
    Credential, MediaItem, MediaSource, PendingProgress, PostContent, PublishOutcome,
    SocialProvider,
};
use t3rnel_social::providers::zernio::ZernioProvider;
use t3rnel_social::types::SocialAccount;

const ALLOWED_TARGETS: &[(&str, &str)] = &[
    ("instagram", "6a903ff777555aae01009a8f"),
    ("youtube", "6b329d0fc1f48589b2f1f1e3"),
];

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn load_env_key(env_file: &str, key_name: &str) -> Result<String, String> {
    if let Ok(v) = std::env::var(key_name) {
        if !v.trim().is_empty() {
            return Ok(v);
        }
    }
    let text = std::fs::read_to_string(env_file)
        .map_err(|e| format!("failed to read {env_file}: {e}"))?;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key_name {
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    return Ok(val.to_string());
                }
            }
        }
    }
    Err(format!("missing secret {key_name} in env or {env_file}"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let platform = arg_val(&args, "--platform").ok_or("missing --platform")?;
    let account_id = arg_val(&args, "--account-id").ok_or("missing --account-id")?;
    let env_key = arg_val(&args, "--env-key").ok_or("missing --env-key")?;
    let video_path = PathBuf::from(arg_val(&args, "--video").ok_or("missing --video")?);
    let caption_file = PathBuf::from(arg_val(&args, "--caption-file").ok_or("missing --caption-file")?);
    let title = arg_val(&args, "--title").unwrap_or_default();
    let env_file = arg_val(&args, "--env-file").unwrap_or_else(|| "/mnt/ext4_work/t3rnel/.env".into());
    let synthetic = args.iter().any(|a| a == "--synthetic");

    if !ALLOWED_TARGETS
        .iter()
        .any(|(p, id)| *p == platform.as_str() && *id == account_id.as_str())
    {
        return Err(format!(
            "REFUSED: ({platform}, {account_id}) is outside the 2026-12-28 operator allowlist (IG @t3ratech + YouTube @t3ratech only)"
        )
        .into());
    }
    if !video_path.is_file() {
        return Err(format!("video file missing: {}", video_path.display()).into());
    }
    let caption = std::fs::read_to_string(&caption_file)?;
    if caption.trim().is_empty() {
        return Err("caption file is empty".into());
    }
    let api_key = load_env_key(&env_file, &env_key)?;

    let account = SocialAccount {
        id: format!("{platform}_t3ratech"),
        platform: platform.clone(),
        provider: Some("zernio".into()),
        label: Some("t3ratech".into()),
        credential_ref: env_key,
        credential_refs: HashMap::new(),
        credential_fields: HashMap::new(),
        policy: None,
        disabled: false,
    };
    let cred = Credential::new(api_key).with_field("account_id", &account_id);

    let mut settings = json!({
        "publish_now": true,
        "contains_synthetic_media": synthetic,
        "is_aigc": synthetic,
    });
    if platform == "instagram" {
        settings["content_type"] = json!("reels");
        settings["share_to_feed"] = json!(true);
    }
    if platform == "youtube" {
        if title.trim().is_empty() {
            return Err("youtube requires --title".into());
        }
        settings["title"] = json!(title.trim());
        settings["visibility"] = json!("public");
    }

    let content = PostContent {
        text: caption.trim().to_string(),
        media: vec![MediaItem {
            source: MediaSource::Path {
                path: video_path.display().to_string(),
            },
            mime: Some("video/mp4".into()),
            alt_text: None,
        }],
        settings,
    };

    let provider = ZernioProvider::new();
    let outcome = provider.publish(&account, &cred, content).await?;
    match outcome {
        PublishOutcome::Published(r) => {
            println!(
                "{}",
                json!({
                    "ok": true,
                    "state": "published",
                    "platform": platform,
                    "account_id": account_id,
                    "platform_post_id": r.platform_post_id,
                    "platform_url": r.platform_url,
                })
            );
        }
        PublishOutcome::Accepted { mut pending_data } => {
            let mut last = pending_data.clone();
            for _ in 0..36 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                match provider.check_progress(&account, &cred, pending_data.clone()).await? {
                    PendingProgress::Completed(r) => {
                        println!(
                            "{}",
                            json!({
                                "ok": true,
                                "state": "published",
                                "platform": platform,
                                "account_id": account_id,
                                "platform_post_id": r.platform_post_id,
                                "platform_url": r.platform_url,
                            })
                        );
                        return Ok(());
                    }
                    PendingProgress::Pending { pending_data: next } => {
                        pending_data = next.clone();
                        last = next;
                    }
                    PendingProgress::Ready { pending_data: next } => {
                        match provider.finalize(&account, &cred, next).await? {
                            PendingProgress::Completed(r) => {
                                println!(
                                    "{}",
                                    json!({
                                        "ok": true,
                                        "state": "published",
                                        "platform": platform,
                                        "account_id": account_id,
                                        "platform_post_id": r.platform_post_id,
                                        "platform_url": r.platform_url,
                                    })
                                );
                                return Ok(());
                            }
                            other => {
                                return Err(format!("unexpected finalize outcome: {other:?}").into());
                            }
                        }
                    }
                }
            }
            println!(
                "{}",
                json!({
                    "ok": true,
                    "state": "pending",
                    "platform": platform,
                    "account_id": account_id,
                    "pending_data": last,
                })
            );
        }
    }
    Ok(())
}

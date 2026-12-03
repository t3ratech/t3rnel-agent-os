// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Live X-post smoke test: `cargo run -p t3rnel-social --example x_smoke -- <route>`
//! where <route> is `upload-post` or `buffer`. Posts a real tweet through
//! the named provider only (single-provider registry, so no failover can
//! double-post). Credentials come from UPLOAD_POST_API_KEY / BUFFER_API_KEY.

use std::sync::Arc;

use t3rnel_social::budget::Ledger;
use t3rnel_social::provider::{Credential, PostContent};
use t3rnel_social::publish::{MapCredentials, PublishRequest, Publisher};
use t3rnel_social::queue::{MemoryStore, Queue};
use t3rnel_social::registry::Registry;
use t3rnel_social::{BudgetLimits, PostClass, SocialAccount, SocialRoute};

#[tokio::main]
async fn main() {
    let route = std::env::args().nth(1).unwrap_or_else(|| "upload-post".into());
    let (provider_id, cred_env, user_field) = match route.as_str() {
        "buffer" => ("buffer", "BUFFER_API_KEY", None),
        // upload-post `user` is the Upload-Post *profile* name (e.g. "T3rnel"),
        // not the social handle — the API rejects social usernames.
        _ => ("upload-post", "UPLOAD_POST_API_KEY", Some("T3rnel")),
    };

    let secret = std::env::var(cred_env)
        .unwrap_or_else(|_| panic!("{cred_env} not set — source .env first"));

    let registry = Arc::new(Registry::new());
    match provider_id {
        "buffer" => registry.register(Arc::new(
            t3rnel_social::providers::buffer::BufferProvider::new(),
        )),
        _ => registry.register(Arc::new(
            t3rnel_social::providers::upload_post::UploadPostProvider::new(),
        )),
    }

    let account = SocialAccount {
        id: format!("x_{provider_id}"),
        platform: "x".into(),
        provider: Some(provider_id.into()),
        label: Some("t3ratech".into()),
        credential_ref: cred_env.into(),
        credential_fields: user_field
            .map(|u| [("user".to_string(), u.to_string())].into_iter().collect())
            .unwrap_or_default(),
        policy: None,
        disabled: false,
    };

    let mut creds = MapCredentials::new();
    let mut credential = Credential::new(secret);
    if let Some(u) = user_field {
        credential = credential.with_field("user", u);
    }
    creds.insert(cred_env, credential);

    let mut ledger = Ledger::new(BudgetLimits::default());
    ledger.register_account(&account, Default::default());

    let publisher = Publisher::new(
        Arc::new(Queue::new(Arc::new(MemoryStore::new()))),
        registry,
        Arc::new(tokio::sync::RwLock::new(ledger)),
        Arc::new(creds),
        vec![SocialRoute {
            platform: "x".into(),
            providers: vec![provider_id.into()],
        }],
    );

    let text = format!(
        "T3rnel social fabric live check — posted via the {provider_id} provider. #test"
    );
    let settings = if provider_id == "buffer" {
        serde_json::json!({"mode": "shareNow"})
    } else {
        serde_json::json!({})
    };

    println!("publishing via {provider_id}: {text}");
    let record = publisher
        .publish(PublishRequest {
            account,
            content_hash: format!("smoke-{provider_id}"),
            content: PostContent {
                text,
                media: vec![],
                settings,
            },
            class: PostClass::Manual,
            scheduled_for: None,
        })
        .await
        .expect("publish failed");

    println!(
        "destination {} state={:?} post_id={:?} url={:?} error={:?}",
        record.id, record.state, record.platform_post_id, record.platform_url, record.last_error
    );
    for attempt in &record.attempt_chain {
        println!("  attempt provider={} outcome={:?}", attempt.provider, attempt.outcome);
    }
}

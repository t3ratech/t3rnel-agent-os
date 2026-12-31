//! Routes for the user's AI keys: list, change settings, add or replace, remove, test.
//!
//! A key's value goes in and never comes out.

use crate::routes::{remove_secret_env, write_secret_env, AppState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use t3rnel_kernel::ai_keys::KeyProvider;
use t3rnel_memory::llm_keys::{KeySettings, TierName};
use t3rnel_router::KeyState;
use t3rnel_runtime::key_pool::PooledKey;
use t3rnel_runtime::llm_errors::classify_error;

/// GET /api/llm/keys: every key that is set, by provider, in the order of use.
pub async fn list(State(state): State<Arc<AppState>>) -> Response {
    let now = Utc::now();
    let mut keys = Vec::new();
    for provider in state.kernel.key_providers() {
        let found = state.kernel.key_pool.keys(&provider.id, &provider.base);
        for (place, key) in (1..).zip(&found) {
            keys.push(describe(&provider, key, place, now));
        }
    }
    Json(json!({ "schema_version": "1.0", "keys": keys })).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    enabled: Option<bool>,
    account: Option<String>,
    tier: Option<TierName>,
    reserved_for: Option<Vec<String>>,
    /// 1 is used first.
    order: Option<usize>,
}

/// PATCH /api/llm/keys/{name}: change the fields that are given.
pub async fn change(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(change): Json<Change>,
) -> Response {
    let Some((provider, _)) = state.kernel.ai_key(&name) else {
        return no_such_key(&name);
    };
    let pool = &state.kernel.key_pool;
    let settings = KeySettings {
        enabled: change.enabled,
        account: change.account,
        tier: change.tier,
        reserved_for: change.reserved_for,
        position: None,
    };
    let moved = match change.order {
        Some(place) => pool.move_to(&provider.id, &provider.base, &name, place),
        None => Ok(()),
    };
    match moved.and_then(|()| pool.update(&name, &settings)) {
        Ok(_) => show(&state, &name),
        Err(e) => failed(
            StatusCode::INTERNAL_SERVER_ERROR,
            "not_saved",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewValue {
    value: String,
    account: Option<String>,
}

/// PUT /api/llm/keys/{name}/value: add a key, or replace its value.
pub async fn set_value(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(new): Json<NewValue>,
) -> Response {
    if state.kernel.key_provider(&name).is_none() {
        let message = format!(
            "'{name}' is not the name of an AI key. Use the provider's name for its first key, \
             such as GEMINI_API_KEY, and add _2, _3 and so on for the others"
        );
        return failed(StatusCode::BAD_REQUEST, "bad_name", message);
    }
    let value = new.value.trim();
    // It becomes one line of a file: a line break in it would add a setting of its own.
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        let message = "The key is empty or has spaces, line breaks or other odd characters";
        return failed(StatusCode::BAD_REQUEST, "bad_value", message.to_string());
    }
    let secrets = state.kernel.config.home_dir.join("secrets.env");
    let before = std::fs::read(&secrets).ok();
    state.kernel.store_credential(&name, value);
    if !is_now(&state, &name, Some(value)) {
        if let Err(e) = write_secret_env(&secrets, &name, value) {
            return failed(
                StatusCode::INTERNAL_SERVER_ERROR,
                "not_saved",
                e.to_string(),
            );
        }
    }
    if !is_now(&state, &name, Some(value)) {
        // Left in the file, the refused value would take over once the other one is removed.
        let undone = match before {
            Some(before) => std::fs::write(&secrets, before),
            None => std::fs::remove_file(&secrets),
        };
        if let Err(e) = undone {
            return failed(
                StatusCode::INTERNAL_SERVER_ERROR,
                "not_undone",
                e.to_string(),
            );
        }
        return kept_elsewhere(&name);
    }
    if let Some((_, key)) = state.kernel.ai_key(&name) {
        let settings = KeySettings {
            account: new.account,
            ..Default::default()
        };
        if let Err(e) = state.kernel.key_pool.update(&key.found.name, &settings) {
            return failed(
                StatusCode::INTERNAL_SERVER_ERROR,
                "not_saved",
                e.to_string(),
            );
        }
        return show(&state, &name);
    }
    // Its value is that of another key, which is the one listed.
    let message = format!("{name} is saved, but another of the provider's keys has the same value");
    failed(StatusCode::CONFLICT, "same_value", message)
}

/// DELETE /api/llm/keys/{name}: remove a key and what is stored about it.
pub async fn remove(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    if state.kernel.key_provider(&name).is_none() || is_now(&state, &name, None) {
        return no_such_key(&name);
    }
    state.kernel.remove_credential(&name);
    let secrets = state.kernel.config.home_dir.join("secrets.env");
    if let Err(e) = remove_secret_env(&secrets, &name) {
        return failed(
            StatusCode::INTERNAL_SERVER_ERROR,
            "not_saved",
            e.to_string(),
        );
    }
    state.kernel.refresh_credentials();
    if !is_now(&state, &name, None) {
        return kept_elsewhere(&name);
    }
    match state.kernel.key_pool.forget(&name) {
        Ok(()) => Json(json!({ "schema_version": "1.0", "removed": name })).into_response(),
        Err(e) => failed(
            StatusCode::INTERNAL_SERVER_ERROR,
            "not_saved",
            e.to_string(),
        ),
    }
}

/// POST /api/llm/keys/{name}/test: one small real call with this key.
pub async fn test(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let Some((provider, key)) = state.kernel.ai_key(&name) else {
        return no_such_key(&name);
    };
    let result = state.kernel.test_ai_key(&provider, key).await;
    let key = view(&state, &name);
    match result {
        Ok(()) => Json(json!({ "schema_version": "1.0", "ok": true, "key": key })).into_response(),
        Err(e) => {
            let message = classify_error(&e.to_string(), None).sanitized_message;
            let body =
                json!({ "schema_version": "1.0", "ok": false, "message": message, "key": key });
            Json(body).into_response()
        }
    }
}

/// Whether a key has this value now, or is not set at all.
fn is_now(state: &AppState, name: &str, value: Option<&str>) -> bool {
    state.kernel.resolve_credential(name).as_deref() == value
}

fn view(state: &AppState, name: &str) -> Option<Value> {
    let (provider, _) = state.kernel.ai_key(name)?;
    let keys = state.kernel.key_pool.keys(&provider.id, &provider.base);
    let index = keys.iter().position(|key| key.found.name == name)?;
    Some(describe(&provider, &keys[index], index + 1, Utc::now()))
}

fn show(state: &AppState, name: &str) -> Response {
    match view(state, name) {
        Some(key) => Json(json!({ "schema_version": "1.0", "key": key })).into_response(),
        None => no_such_key(name),
    }
}

fn describe(provider: &KeyProvider, key: &PooledKey, place: usize, now: DateTime<Utc>) -> Value {
    let stored = &key.stored;
    let resting: Vec<_> = stored.key.pauses.iter().filter(|p| p.until > now).collect();
    let state = if !stored.key.enabled {
        "off"
    } else if stored.key.state == KeyState::Rejected {
        "rejected"
    } else if !resting.is_empty() {
        "quota_used"
    } else if stored.key.state == KeyState::Working {
        "working"
    } else {
        "untested"
    };
    json!({
        "name": key.found.name,
        "provider": provider.id,
        "account": key.account(),
        "source": if key.found.from_store { "store" } else { "env" },
        "order": place,
        "enabled": stored.key.enabled,
        "tier": TierName::from(stored.key.tier),
        "reserved_for": stored.key.reserved_for,
        "state": state,
        "state_since": stored.state_since,
        "resets_at": resting.iter().map(|pause| pause.until).min(),
        "resting": resting
            .iter()
            .map(|pause| json!({ "model": pause.model, "until": pause.until }))
            .collect::<Vec<_>>(),
        "last_ok_at": stored.last_ok_at,
        "same_as": key.found.same_as,
        "hides_environment": key.found.hides_environment,
    })
}

fn no_such_key(name: &str) -> Response {
    let message = format!("No AI key named '{name}' is set");
    failed(StatusCode::NOT_FOUND, "no_such_key", message)
}

fn kept_elsewhere(name: &str) -> Response {
    let message = format!(
        "{name} is also set in a .env file or in the environment T3rnel was started with. \
         Change it there"
    );
    failed(StatusCode::CONFLICT, "set_elsewhere", message)
}

fn failed(status: StatusCode, code: &str, message: String) -> Response {
    let error = json!({ "code": code, "message": message });
    let body = json!({ "schema_version": "1.0", "error": error });
    (status, Json(body)).into_response()
}

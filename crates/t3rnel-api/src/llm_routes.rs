//! Routes for the AI call record: single attempts and sums.

use crate::routes::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::sync::Arc;
use t3rnel_memory::llm_calls::{CallFilter, UsageGroup};

const DEFAULT_ROWS: u32 = 100;
const DEFAULT_HOURS: u32 = 24;
/// Ten years: more than the record will hold, and safe to subtract from today.
const MAX_HOURS: u32 = 10 * 366 * 24;

#[derive(Deserialize)]
pub struct CallsQuery {
    request_id: Option<String>,
    caller: Option<String>,
    provider: Option<String>,
    key: Option<String>,
    model: Option<String>,
    status: Option<String>,
    limit: Option<u32>,
}

/// GET /api/llm/calls: the newest attempts, optionally filtered.
pub async fn calls(
    State(state): State<Arc<AppState>>,
    Query(query): Query<CallsQuery>,
) -> Response {
    let filter = CallFilter {
        request_id: query.request_id,
        caller_id: query.caller,
        provider: query.provider,
        key_name: query.key,
        model: query.model,
        status: query.status,
    };
    let record = state.kernel.memory.llm_calls();
    match record.recent(&filter, query.limit.unwrap_or(DEFAULT_ROWS)) {
        Ok(calls) => Json(serde_json::json!({
            "calls": calls,
            "dropped": record.recorder().dropped(),
        }))
        .into_response(),
        Err(e) => failed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct UsageQuery {
    hours: Option<u32>,
    /// Comma-separated: caller, provider, key, requested_model, model.
    by: Option<String>,
}

/// GET /api/llm/usage: attempts, failures, tokens and cost, grouped as asked.
pub async fn usage(
    State(state): State<Arc<AppState>>,
    Query(query): Query<UsageQuery>,
) -> Response {
    let groups: Result<Vec<UsageGroup>, String> = query
        .by
        .as_deref()
        .unwrap_or("provider,key,model")
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::parse)
        .collect();
    let groups = match groups {
        Ok(groups) => groups,
        Err(e) => return failed(StatusCode::BAD_REQUEST, e),
    };
    let hours = query.hours.unwrap_or(DEFAULT_HOURS).clamp(1, MAX_HOURS);
    let since = Utc::now() - Duration::hours(i64::from(hours));
    let record = state.kernel.memory.llm_calls();
    match record.usage(since, &groups) {
        Ok(usage) => Json(serde_json::json!({
            "hours": hours,
            "usage": usage,
            "dropped": record.recorder().dropped(),
        }))
        .into_response(),
        Err(e) => failed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn failed(status: StatusCode, error: String) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

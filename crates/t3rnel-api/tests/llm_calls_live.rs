//! A plugin's AI call against a local provider, read back through the real router.

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use t3rnel_kernel::T3rnelKernel;
use t3rnel_memory::llm_calls::CallFilter;
use t3rnel_types::config::{DefaultModelConfig, KernelConfig};

const API_KEY: &str = "llm-calls-test-only";
const KEY_NAME: &str = "T3RNEL_TEST_LLM_CALLS_KEY";
const KEY_VALUE: &str = "planted-provider-key";

/// Refuses the first question with 429, then answers. The check at daemon start is always answered.
async fn start_provider() -> String {
    let requests = Arc::new(AtomicUsize::new(0));
    let answer = move |Json(request): Json<Value>| {
        let requests = requests.clone();
        async move {
            let asked = request.to_string().contains("a private question");
            if asked && requests.fetch_add(1, Ordering::SeqCst) == 0 {
                let error = json!({"error": {"message": "slow down"}});
                return (StatusCode::TOO_MANY_REQUESTS, Json(error));
            }
            let reply = json!({
                "model": "small-model-2",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": "a private answer"}}],
                "usage": {"prompt_tokens": 9, "completion_tokens": 3}
            });
            (StatusCode::OK, Json(reply))
        }
    };
    serve(Router::new().route("/v1/chat/completions", post(answer))).await
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    format!("http://{address}")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_call_is_recorded_and_can_be_read_back() {
    std::env::set_var(KEY_NAME, KEY_VALUE);
    let provider = start_provider().await;
    let home = tempfile::tempdir().unwrap();
    let config = KernelConfig {
        home_dir: home.path().into(),
        data_dir: home.path().join("data"),
        api_key: API_KEY.into(),
        default_model: DefaultModelConfig {
            provider: "acme".into(),
            model: "small-model".into(),
            api_key_env: KEY_NAME.into(),
            base_url: Some(format!("{provider}/v1")),
            subprocess_timeout_secs: None,
        },
        disable_fallback: true,
        ..Default::default()
    };
    let kernel = Arc::new(T3rnelKernel::boot_with_config(config).unwrap());
    kernel.set_self_handle();
    let address = "127.0.0.1:0".parse().unwrap();
    let (router, _state) = t3rnel_api::server::build_router(kernel.clone(), address).await;
    let base = serve(router).await;

    let (text, _, _) = kernel
        .complete_text_for_plugin("demo-plugin", "", "a private question", 0.0, 16)
        .await
        .unwrap();
    assert_eq!(text, "a private answer");
    let recorder = kernel.memory.llm_calls().recorder();
    assert!(recorder.flush(Duration::from_secs(10)));

    let client = reqwest::Client::new();
    let get = |path: &str| client.get(format!("{base}{path}"));
    for path in ["/api/llm/calls", "/api/llm/usage"] {
        let response = get(path).send().await.unwrap();
        assert_eq!(response.status(), 401, "{path} was made public");
    }

    let response = get("/api/llm/calls?caller=demo-plugin")
        .bearer_auth(API_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = response.text().await.unwrap();
    for secret in [KEY_VALUE, "a private question", "a private answer"] {
        assert!(!body.contains(secret), "the record holds '{secret}'");
    }
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["dropped"], 0);
    let calls = body["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 2, "one row per attempt: {calls:?}");
    let (answered, refused) = (&calls[0], &calls[1]);
    assert_eq!(answered["request_id"], refused["request_id"]);
    assert_eq!(refused["status"], "rate_limited");
    assert_eq!(refused["input_tokens"], Value::Null);
    assert_eq!(answered["status"], "ok");
    assert_eq!(answered["caller_kind"], "plugin");
    assert_eq!(answered["provider"], "acme");
    assert_eq!(answered["key_name"], KEY_NAME);
    assert_eq!(answered["model"], "small-model");
    assert_eq!(answered["served_model"], "small-model-2");
    assert_eq!(answered["input_tokens"], 9);
    assert_eq!(answered["cost_usd"], Value::Null, "no price is known");

    let usage: Value = get("/api/llm/usage?hours=1&by=caller,key")
        .bearer_auth(API_KEY)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = usage["usage"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["caller_id"] == "demo-plugin")
        .unwrap();
    assert_eq!(key["key_name"], KEY_NAME);
    assert_eq!(key["attempts"], 2);
    assert_eq!(key["ok"], 1);
    assert_eq!(key["rate_limited"], 1);
    assert_eq!(key["output_tokens"], 3);

    let response = get("/api/llm/usage?by=prompt")
        .bearer_auth(API_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    // The provider check at start runs in the background and is recorded like any other call.
    let checked = CallFilter {
        caller_id: Some("startup-check".into()),
        ..Default::default()
    };
    let record = kernel.memory.llm_calls();
    let mut checks = Vec::new();
    for _ in 0..100 {
        record.recorder().flush(Duration::from_secs(10));
        checks = record.recent(&checked, 10).unwrap();
        if !checks.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, "ok");
    assert_eq!(checks[0].key_name.as_deref(), Some(KEY_NAME));
    kernel.shutdown();
}

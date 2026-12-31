//! AI keys through the real router: listed, changed, added while running, tested and removed.

use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use reqwest::Method;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use t3rnel_kernel::T3rnelKernel;
use t3rnel_types::config::{DefaultModelConfig, KernelConfig};

const API_KEY: &str = "llm-keys-test-only";
const FIRST: &str = "KEYROUTETEST_API_KEY";
const SECOND: &str = "KEYROUTETEST_API_KEY_2";
const THIRD: &str = "KEYROUTETEST_API_KEY_3";

/// The value says how the provider treats the key: `limited…`, `refused…`, or it answers with it.
async fn provider(headers: HeaderMap) -> (StatusCode, Json<Value>) {
    let key = headers["authorization"].to_str().unwrap().to_string();
    let key = key.trim_start_matches("Bearer ").to_string();
    if key.starts_with("limited") {
        let error = json!({"error": {"message": "quota: retry after 900 seconds"}});
        return (StatusCode::TOO_MANY_REQUESTS, Json(error));
    }
    if key.starts_with("refused") {
        let message = format!("Incorrect API key provided: {key}");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"message": message}})),
        );
    }
    let reply = json!({
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": format!("by {key}")}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1}
    });
    (StatusCode::OK, Json(reply))
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    format!("http://{address}")
}

struct Daemon {
    base: String,
    client: reqwest::Client,
    kernel: Arc<T3rnelKernel>,
    /// Everything the API said, to search for key values.
    said: std::sync::Mutex<String>,
}

impl Daemon {
    async fn call(&self, method: Method, path: &str, body: Value) -> (u16, Value) {
        let url = format!("{}/api/llm/keys{path}", self.base);
        let mut request = self.client.request(method, url).bearer_auth(API_KEY);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        self.said.lock().unwrap().push_str(&text);
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// `(name, state)` of this test's keys, in the order of use.
    async fn keys(&self) -> Vec<(String, String)> {
        let (status, body) = self.call(Method::GET, "", Value::Null).await;
        assert_eq!(status, 200);
        let text = |value: &Value| value.as_str().unwrap().to_string();
        let keys = body["keys"].as_array().unwrap().iter();
        keys.filter(|key| key["provider"] == "keyroutetest")
            .map(|key| (text(&key["name"]), text(&key["state"])))
            .collect()
    }

    async fn ask(&self) -> Result<String, String> {
        let kernel = &self.kernel;
        let asked = kernel.complete_text_for_plugin("demo", "", "hello", 0.0, 16);
        asked.await.map(|(text, _, _)| text)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_are_managed_while_the_daemon_runs() {
    let provider = serve(Router::new().route("/v1/chat/completions", post(provider))).await;
    let home = tempfile::tempdir().unwrap();
    let env_file = home.path().join(".env");
    let two =
        format!("{FIRST}=limited-one\n{FIRST}_ACCOUNT=one@example.com\n{SECOND}=refused-two\n");
    std::fs::write(&env_file, &two).unwrap();
    let config = KernelConfig {
        home_dir: home.path().into(),
        data_dir: home.path().join("data"),
        api_key: API_KEY.into(),
        default_model: DefaultModelConfig {
            provider: "keyroutetest".into(),
            model: "m1".into(),
            api_key_env: FIRST.into(),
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
    let daemon = Daemon {
        base: serve(router).await,
        client: reqwest::Client::new(),
        kernel,
        said: Default::default(),
    };
    let row = |name: &str, state: &str| (name.to_string(), state.to_string());

    let open = daemon.client.get(format!("{}/api/llm/keys", daemon.base));
    assert_eq!(
        open.send().await.unwrap().status(),
        401,
        "the list is not public"
    );

    // Neither key can answer: the error names both, and the list says why.
    let error = daemon.ask().await.unwrap_err();
    assert!(error.contains(FIRST) && error.contains(SECOND), "{error}");
    assert_eq!(
        daemon.keys().await,
        [row(FIRST, "quota_used"), row(SECOND, "rejected")]
    );

    // A third key, added to the file while running, answers the next call.
    std::fs::write(&env_file, format!("{two}{THIRD}=good-three\n")).unwrap();
    assert_eq!(daemon.ask().await.unwrap(), "by good-three");
    assert_eq!(daemon.keys().await[2], row(THIRD, "working"));

    // Order, account and off.
    let change = json!({"order": 1, "account": "three@example.com"});
    let (status, body) = daemon
        .call(Method::PATCH, &format!("/{THIRD}"), change)
        .await;
    assert_eq!((status, &body["key"]["order"]), (200, &json!(1)));
    assert_eq!(body["key"]["account"], "three@example.com");
    assert_eq!(daemon.keys().await[0], row(THIRD, "working"));
    let off = json!({"enabled": false});
    daemon.call(Method::PATCH, &format!("/{THIRD}"), off).await;
    assert_eq!(daemon.keys().await[0], row(THIRD, "off"));
    assert!(daemon.ask().await.is_err());

    // A fourth key through the API: added, used, tested, replaced with a bad one, removed.
    let fourth = format!("{FIRST}_4");
    let value = |value: &str| json!({"value": value, "account": "four@example.com"});
    let path = format!("/{fourth}/value");
    let (status, body) = daemon.call(Method::PUT, &path, value("good-four")).await;
    assert_eq!(
        (status, &body["key"]["account"]),
        (200, &json!("four@example.com"))
    );
    assert_eq!(daemon.ask().await.unwrap(), "by good-four");
    let test = format!("/{fourth}/test");
    let (_, body) = daemon.call(Method::POST, &test, Value::Null).await;
    assert_eq!(body["ok"], true, "{body}");
    daemon.call(Method::PUT, &path, value("refused-four")).await;
    let (_, body) = daemon.call(Method::POST, &test, Value::Null).await;
    assert_eq!(
        (&body["ok"], &body["key"]["state"]),
        (&json!(false), &json!("rejected"))
    );
    let (status, _) = daemon
        .call(Method::DELETE, &format!("/{fourth}"), Value::Null)
        .await;
    assert_eq!(status, 200);
    assert_eq!(daemon.keys().await.len(), 3);

    // What cannot be done is refused with a reason.
    let refused = [
        (
            Method::PUT,
            "/PATH/value".to_string(),
            value("x"),
            400,
            "bad_name",
        ),
        (
            Method::PUT,
            path.clone(),
            value("a\nT3RNEL_ALLOW_NO_AUTH=1"),
            400,
            "bad_value",
        ),
        (
            Method::PUT,
            format!("/{FIRST}/value"),
            value("other"),
            409,
            "set_elsewhere",
        ),
        (
            Method::DELETE,
            format!("/{FIRST}"),
            Value::Null,
            409,
            "set_elsewhere",
        ),
        (
            Method::PATCH,
            format!("/{FIRST}_9"),
            json!({}),
            404,
            "no_such_key",
        ),
    ];
    for (method, path, body, expected, code) in refused {
        let (status, answer) = daemon.call(method, &path, body).await;
        assert_eq!(
            (status, &answer["error"]["code"]),
            (expected, &json!(code)),
            "{path}"
        );
    }

    // A refused value is not left behind to take over later.
    let secrets = std::fs::read_to_string(home.path().join("secrets.env")).unwrap_or_default();
    assert!(!secrets.contains("other"), "the refused key was kept");

    let said = daemon.said.lock().unwrap().clone();
    for value in [
        "limited-one",
        "refused-two",
        "good-three",
        "good-four",
        "refused-four",
    ] {
        assert!(!said.contains(value), "the API gave away '{value}'");
    }
    daemon.kernel.shutdown();
}

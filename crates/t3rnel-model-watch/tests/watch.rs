//! Model Watch against a mock provider and a mock WhatsApp gateway.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use serde_json::{json, Value};
use t3rnel_model_watch as mw;

#[derive(Clone, Default)]
struct Provider {
    seen: Arc<Mutex<Vec<Value>>>,
}

fn answer(model: &str, body: &Value, embedding: bool) -> (StatusCode, Json<Value>) {
    match model {
        "retired" | "retired-embed" => (StatusCode::GONE, Json(json!({"detail": "The model 'retired' has reached its end of life and is no longer available."}))),
        "missing" => (StatusCode::NOT_FOUND, Json(json!({"detail": "Function 'x': Not found for account"}))),
        "busy" => (StatusCode::TOO_MANY_REQUESTS, Json(json!({"detail": "slow down"}))),
        "asymmetric" if body.get("input_type").is_none() => {
            (StatusCode::BAD_REQUEST, Json(json!({"message": "'input_type' parameter is required for asymmetric models"})))
        }
        _ if embedding => (StatusCode::OK, Json(json!({"data": [{"embedding": [0.1, 0.2, 0.3]}]}))),
        _ => (StatusCode::OK, Json(json!({"choices": [{"message": {"content": "p"}}]}))),
    }
}

async fn chat(State(p): State<Provider>, Json(b): Json<Value>) -> (StatusCode, Json<Value>) {
    p.seen.lock().unwrap().push(b.clone());
    answer(b["model"].as_str().unwrap_or(""), &b, false)
}

async fn embed(State(p): State<Provider>, Json(b): Json<Value>) -> (StatusCode, Json<Value>) {
    p.seen.lock().unwrap().push(b.clone());
    answer(b["model"].as_str().unwrap_or(""), &b, true)
}

async fn serve(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://127.0.0.1:{port}")
}

async fn models() -> Json<Value> {
    Json(json!({"data": [{"id": "retired-embed"}, {"id": "new-embed-2"}, {"id": "small-embed-1"}, {"id": "asymmetric"}, {"id": "some-chat"}]}))
}

async fn provider() -> (String, Provider) {
    let p = Provider::default();
    let app = Router::new()
        .route("/v1/models", axum::routing::get(models))
        .route("/v1/chat/completions", post(chat))
        .route("/v1/embeddings", post(embed))
        .with_state(p.clone());
    (serve(app).await, p)
}

#[tokio::test]
async fn each_kind_of_failure_is_told_apart() {
    let (base, _) = provider().await;
    let c = reqwest::Client::new();
    let url = format!("{base}/v1");
    let cases = [
        ("live", mw::Kind::Chat, mw::Class::Ok),
        ("retired", mw::Kind::Chat, mw::Class::Gone),
        ("missing", mw::Kind::Chat, mw::Class::NotFound),
        ("busy", mw::Kind::Chat, mw::Class::RateLimited),
        ("retired", mw::Kind::Embedding, mw::Class::Gone),
    ];
    for (model, kind, want) in cases {
        let v = mw::probe(&c, &url, "k", model, kind).await;
        assert_eq!(v.class, want, "{model} {kind:?}: {v:?}");
    }
    // nothing listening: no answer at all
    let v = mw::probe(&c, "http://127.0.0.1:1/v1", "k", "live", mw::Kind::Chat).await;
    assert_eq!(v.class, mw::Class::Network);
}

#[tokio::test]
async fn an_embedding_model_that_needs_input_type_is_tested_properly_and_reports_its_size() {
    let (base, p) = provider().await;
    let v = mw::probe(&reqwest::Client::new(), &format!("{base}/v1"), "k", "asymmetric", mw::Kind::Embedding).await;
    assert_eq!((v.class, v.dims), (mw::Class::Ok, Some(3)));
    assert_eq!(p.seen.lock().unwrap().len(), 2, "one refusal, one retry with input_type");
}

#[tokio::test]
async fn the_whole_run_drops_the_retired_model_rewrites_the_file_and_tells_the_operator() {
    let (base, _) = provider().await;
    let wa: Arc<Mutex<Vec<Value>>> = Arc::default();
    async fn notify(State(w): State<Arc<Mutex<Vec<Value>>>>, Json(b): Json<Value>) -> StatusCode {
        w.lock().unwrap().push(b);
        StatusCode::OK
    }
    let gw = serve(Router::new().route("/notify", post(notify)).with_state(wa.clone())).await;

    let templates = format!(
        r#"[providers.acme]
base_url = "{base}/v1"
api_key_env = "ACME_KEY"
models = [
    {{ id = "retired", name = "retired" }},
]

[categories.embeddings]
fallback_chain = [
    {{ provider = "acme", model = "retired", api_key_env = "ACME_KEY" }},
    {{ provider = "acme", model = "live", api_key_env = "ACME_KEY" }},
]

[categories.coding]
fallback_chain = [
    {{ provider = "acme", model = "busy", api_key_env = "ACME_KEY" }},
    {{ provider = "acme", model = "live", api_key_env = "ACME_KEY" }},
]
"#
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("category-templates.toml");
    std::fs::write(&path, &templates).unwrap();

    let providers = mw::parse_providers(&templates);
    let declared = mw::parse_declared(&templates);
    let env: HashMap<String, String> = [("ACME_KEY".to_string(), "secret-value".to_string())].into();
    let verdicts = mw::run_probes(mw::targets(&declared), &providers, &env, 4, Duration::from_secs(30), Duration::from_secs(10)).await;
    let plan = mw::plan(&declared, &verdicts);

    assert_eq!(plan.pruned, vec!["acme/retired".to_string()], "only the permanent failure goes; the busy one stays");
    std::fs::write(&path, mw::apply(&templates, &plan.prune_lines)).unwrap();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(!after.contains("\"retired\"") && after.contains("\"busy\"") && after.contains("\"live\""));

    let msg = mw::notification(&plan).unwrap();
    assert_eq!(mw::notify(&gw, &["+1".to_string(), "+2".to_string()], &msg).await, 2);
    let sent = wa.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert!(sent[0]["text"].as_str().unwrap().contains("\"embeddings\" now starts with acme/live instead of acme/retired"));

    let reg = mw::registry(&declared, &providers, &verdicts, &plan, 1);
    assert_eq!(reg["resolved"]["embeddings"]["model"], "live");
    assert_eq!(reg["resolved"]["coding"]["model"], "busy", "a busy model is still the first choice");
    assert!(!reg.to_string().contains("secret-value"), "a key never reaches the registry");
}

#[tokio::test]
async fn a_missing_key_leaves_the_model_untested_not_removed() {
    let (base, _) = provider().await;
    let t = format!("[providers.acme]\nbase_url = \"{base}/v1\"\napi_key_env = \"ACME_KEY\"\n\n[categories.coding]\nfallback_chain = [\n    {{ provider = \"acme\", model = \"retired\", api_key_env = \"ACME_KEY\" }},\n    {{ provider = \"acme\", model = \"live\", api_key_env = \"ACME_KEY\" }},\n]\n");
    let declared = mw::parse_declared(&t);
    let v = mw::run_probes(mw::targets(&declared), &mw::parse_providers(&t), &HashMap::new(), 2, Duration::from_secs(5), Duration::from_secs(5)).await;
    assert!(v.values().all(|x| x.class == mw::Class::Unprobed));
    assert!(mw::plan(&declared, &v).prune_lines.is_empty());
}

fn embeddings_templates(base: &str, first: &str) -> String {
    format!(
        "[providers.acme]\nbase_url = \"{base}/v1\"\napi_key_env = \"ACME_KEY\"\n\n[categories.embeddings]\nfallback_chain = [\n    {{ provider = \"acme\", model = \"{first}\", api_key_env = \"ACME_KEY\" }},\n]\n"
    )
}

#[tokio::test]
async fn when_no_embedding_model_works_the_provider_is_asked_what_it_has_and_the_working_ones_go_first() {
    let (base, _) = provider().await;
    let t = embeddings_templates(&base, "retired");
    let providers = mw::parse_providers(&t);
    let declared = mw::parse_declared(&t);
    let env: HashMap<String, String> = [("ACME_KEY".to_string(), "k".to_string())].into();
    let verdicts = mw::run_probes(mw::targets(&declared), &providers, &env, 2, Duration::from_secs(10), Duration::from_secs(5)).await;
    let plan = mw::plan(&declared, &verdicts);
    assert_eq!(plan.dead_chains, vec!["embeddings".to_string()], "the only model is gone, so nothing is removed yet");
    let found = mw::discover_embeddings(&declared, &providers, &env, &verdicts, &plan, Duration::from_secs(5), 12).await;
    let names: Vec<_> = found.iter().map(|f| f.model.as_str()).collect();
    assert_eq!(names, vec!["small-embed-1", "new-embed-2"], "retired and chat models are not offered; equal sizes: newest name first");
    assert_eq!(found[0].dims, Some(3));
    let out = mw::add_embedding_heads(&t, &found, &providers);
    let first_entry = out.lines().find(|l| l.trim_start().starts_with("{ provider")).unwrap();
    assert!(first_entry.contains("small-embed-1") && first_entry.contains("ACME_KEY"), "{out}");
    assert!(out.contains("\"retired\""), "the old entry is untouched here; the next run drops it once a working one exists");
}

#[tokio::test]
async fn a_provider_with_a_working_embedding_model_is_not_searched() {
    let (base, p) = provider().await;
    let t = embeddings_templates(&base, "live-embed");
    let providers = mw::parse_providers(&t);
    let declared = mw::parse_declared(&t);
    let env: HashMap<String, String> = [("ACME_KEY".to_string(), "k".to_string())].into();
    let verdicts = mw::run_probes(mw::targets(&declared), &providers, &env, 2, Duration::from_secs(10), Duration::from_secs(5)).await;
    let before = p.seen.lock().unwrap().len();
    let plan = mw::plan(&declared, &verdicts);
    let found = mw::discover_embeddings(&declared, &providers, &env, &verdicts, &plan, Duration::from_secs(5), 12).await;
    assert!(found.is_empty());
    assert_eq!(p.seen.lock().unwrap().len(), before, "no extra test calls were made");
}

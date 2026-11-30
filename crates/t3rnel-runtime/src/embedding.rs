//! Embedding driver for vector-based semantic memory.
//!
//! Provides an `EmbeddingDriver` trait and an OpenAI-compatible implementation
//! that works with any provider offering a `/v1/embeddings` endpoint (OpenAI,
//! Groq, Together, Fireworks, Ollama, etc.).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use t3rnel_types::model_catalog::{
    FIREWORKS_BASE_URL, GROQ_BASE_URL, LMSTUDIO_BASE_URL, MISTRAL_BASE_URL, OLLAMA_BASE_URL,
    OPENAI_BASE_URL, TOGETHER_BASE_URL, VLLM_BASE_URL,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// Error type for embedding operations.
#[derive(Debug, thiserror::Error)]
pub enum EmbeddingError {
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("API error (status {status}): {message}")]
    Api { status: u16, message: String },
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("Missing API key: {0}")]
    MissingApiKey(String),
}

/// Configuration for creating an embedding driver.
#[derive(Debug, Clone)]
pub struct EmbeddingConfig {
    /// Provider name (openai, groq, together, ollama, etc.).
    pub provider: String,
    /// Model name (e.g., "text-embedding-3-small", "all-MiniLM-L6-v2").
    pub model: String,
    /// API key (resolved from env var).
    pub api_key: String,
    /// Base URL for the API.
    pub base_url: String,
}

/// Trait for computing text embeddings.
#[async_trait]
pub trait EmbeddingDriver: Send + Sync {
    /// Compute embedding vectors for a batch of texts.
    async fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError>;

    /// Compute the embedding of a text that is being SEARCHED FOR. Asymmetric retrieval models
    /// embed a query differently from stored text; the default treats them alike, which is right
    /// for symmetric models.
    async fn embed_query(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.embed_one(text).await
    }

    /// Compute embedding for a single text.
    async fn embed_one(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        let results = self.embed(&[text]).await?;
        results
            .into_iter()
            .next()
            .ok_or_else(|| EmbeddingError::Parse("Empty embedding response".to_string()))
    }

    /// Return the dimensionality of embeddings produced by this driver.
    fn dimensions(&self) -> usize;
}

/// OpenAI-compatible embedding driver.
///
/// Works with any provider that implements the `/v1/embeddings` endpoint:
/// OpenAI, Groq, Together, Fireworks, Ollama, vLLM, LM Studio, etc.
pub struct OpenAIEmbeddingDriver {
    api_key: Zeroizing<String>,
    base_url: String,
    model: String,
    client: reqwest::Client,
    /// Starts as a guess from the model name; replaced by the length of the first real vector.
    dims: AtomicUsize,
    /// The provider wants every request tagged `query` or `passage` (NVIDIA NeMo, Cohere, Voyage).
    /// Guessed from the model name, and learnt from the provider's own refusal.
    asymmetric: AtomicBool,
}

/// Whether a text is being stored or searched for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InputKind {
    Passage,
    Query,
}

impl InputKind {
    fn as_str(self) -> &'static str {
        match self {
            InputKind::Passage => "passage",
            InputKind::Query => "query",
        }
    }
}

/// Model names known to be asymmetric, so the first request is already right. Anything else
/// that turns out to be asymmetric is learnt from the provider's 400 (see `embed_with`).
fn looks_asymmetric(model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    (m.contains("nemotron") && m.contains("embed")) || m.contains("embedqa") || m.contains("nv-embed")
}

#[derive(Serialize)]
struct EmbedRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
    #[serde(skip_serializing_if = "Option::is_none")]
    input_type: Option<&'a str>,
}

#[derive(Deserialize)]
struct EmbedResponse {
    data: Vec<EmbedData>,
}

#[derive(Deserialize)]
struct EmbedData {
    embedding: Vec<f32>,
}

impl OpenAIEmbeddingDriver {
    /// Create a new OpenAI-compatible embedding driver.
    pub fn new(config: EmbeddingConfig) -> Result<Self, EmbeddingError> {
        // Infer dimensions from model name (common models)
        let dims = infer_dimensions(&config.model);
        let asymmetric = looks_asymmetric(&config.model);

        Ok(Self {
            api_key: Zeroizing::new(config.api_key),
            base_url: config.base_url,
            model: config.model,
            client: reqwest::Client::new(),
            dims: AtomicUsize::new(dims),
            asymmetric: AtomicBool::new(asymmetric),
        })
    }

    /// One request, tagged with `kind` when the provider needs it. A 400 that says `input_type`
    /// is required teaches the driver and the request is retried once, so a new asymmetric model
    /// works without anyone listing it.
    async fn embed_with(
        &self,
        texts: &[&str],
        kind: InputKind,
    ) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        if texts.is_empty() {
            return Ok(vec![]);
        }
        let url = format!("{}/embeddings", self.base_url);
        let mut learnt = false;
        loop {
            let asymmetric = self.asymmetric.load(Ordering::Relaxed);
            let body = EmbedRequest {
                model: &self.model,
                input: texts,
                input_type: asymmetric.then_some(kind.as_str()),
            };
            let mut req = self.client.post(&url).json(&body);
            if !self.api_key.as_str().is_empty() {
                req = req.header("Authorization", format!("Bearer {}", self.api_key.as_str()));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| EmbeddingError::Http(e.to_string()))?;
            let status = resp.status().as_u16();
            if status != 200 {
                let body_text = resp.text().await.unwrap_or_default();
                if status == 400 && !asymmetric && !learnt && body_text.contains("input_type") {
                    self.asymmetric.store(true, Ordering::Relaxed);
                    learnt = true;
                    continue;
                }
                return Err(EmbeddingError::Api {
                    status,
                    message: body_text,
                });
            }
            let data: EmbedResponse = resp
                .json()
                .await
                .map_err(|e| EmbeddingError::Parse(e.to_string()))?;
            let embeddings: Vec<Vec<f32>> = data.data.into_iter().map(|d| d.embedding).collect();
            if let Some(first) = embeddings.first() {
                // The real vector length beats any guess from the model name.
                self.dims.store(first.len(), Ordering::Relaxed);
            }
            debug!(
                "Embedded {} texts (dims={})",
                embeddings.len(),
                embeddings.first().map(|e| e.len()).unwrap_or(0)
            );
            return Ok(embeddings);
        }
    }
}

/// Infer embedding dimensions from model name.
fn infer_dimensions(model: &str) -> usize {
    match model {
        // OpenAI
        "text-embedding-3-small" => 1536,
        "text-embedding-3-large" => 3072,
        "text-embedding-ada-002" => 1536,
        // Sentence Transformers / local models
        "all-MiniLM-L6-v2" => 384,
        "all-MiniLM-L12-v2" => 384,
        "all-mpnet-base-v2" => 768,
        "nomic-embed-text" => 768,
        "mxbai-embed-large" => 1024,
        // NVIDIA NeMo retrieval
        m if m.contains("nemotron-3.5-embed-8b") => 4096,
        m if m.contains("nemotron") && m.contains("embed") => 2048,
        // Default to 1536 (most common)
        _ => 1536,
    }
}

#[async_trait]
impl EmbeddingDriver for OpenAIEmbeddingDriver {
    async fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        self.embed_with(texts, InputKind::Passage).await
    }

    async fn embed_query(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.embed_with(&[text], InputKind::Query)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| EmbeddingError::Parse("Empty embedding response".to_string()))
    }

    fn dimensions(&self) -> usize {
        self.dims.load(Ordering::Relaxed)
    }
}

/// Create an embedding driver from kernel config.
pub fn create_embedding_driver(
    provider: &str,
    model: &str,
    api_key_env: &str,
    custom_base_url: Option<&str>,
) -> Result<Box<dyn EmbeddingDriver + Send + Sync>, EmbeddingError> {
    let api_key = if api_key_env.is_empty() {
        String::new()
    } else {
        std::env::var(api_key_env).unwrap_or_default()
    };

    let base_url = custom_base_url
        .filter(|u| !u.is_empty())
        .map(|u| {
            let trimmed = u.trim_end_matches('/');
            // All OpenAI-compatible embedding providers need /v1 in the path.
            // If the user supplied a bare host URL (e.g. "http://192.168.0.1:11434"),
            // append /v1 so the final request hits {base}/v1/embeddings.
            let needs_v1 = matches!(
                provider,
                "openai"
                    | "groq"
                    | "together"
                    | "fireworks"
                    | "mistral"
                    | "ollama"
                    | "vllm"
                    | "lmstudio"
            );
            if needs_v1 && !trimmed.ends_with("/v1") {
                format!("{trimmed}/v1")
            } else {
                trimmed.to_string()
            }
        })
        .unwrap_or_else(|| match provider {
            "openai" => OPENAI_BASE_URL.to_string(),
            "groq" => GROQ_BASE_URL.to_string(),
            "together" => TOGETHER_BASE_URL.to_string(),
            "fireworks" => FIREWORKS_BASE_URL.to_string(),
            "mistral" => MISTRAL_BASE_URL.to_string(),
            "ollama" => OLLAMA_BASE_URL.to_string(),
            "vllm" => VLLM_BASE_URL.to_string(),
            "lmstudio" => LMSTUDIO_BASE_URL.to_string(),
            other => {
                warn!("Unknown embedding provider '{other}', using OpenAI-compatible format");
                format!("https://{other}/v1")
            }
        });

    // SECURITY: Warn when embedding requests will be sent to an external API
    let is_local = base_url.contains("localhost")
        || base_url.contains("127.0.0.1")
        || base_url.contains("[::1]");
    if !is_local {
        warn!(
            provider = %provider,
            base_url = %base_url,
            "Embedding driver configured to send data to external API — text content will leave this machine"
        );
    }

    let config = EmbeddingConfig {
        provider: provider.to_string(),
        model: model.to_string(),
        api_key,
        base_url,
    };

    let driver = OpenAIEmbeddingDriver::new(config)?;
    Ok(Box::new(driver))
}

/// Compute cosine similarity between two vectors.
///
/// Returns a value in [-1.0, 1.0] where 1.0 = identical direction.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }

    let mut dot = 0.0f32;
    let mut norm_a = 0.0f32;
    let mut norm_b = 0.0f32;

    for i in 0..a.len() {
        dot += a[i] * b[i];
        norm_a += a[i] * a[i];
        norm_b += b[i] * b[i];
    }

    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom < f32::EPSILON {
        0.0
    } else {
        dot / denom
    }
}

/// Serialize an embedding vector to bytes (for SQLite BLOB storage).
pub fn embedding_to_bytes(embedding: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(embedding.len() * 4);
    for &val in embedding {
        bytes.extend_from_slice(&val.to_le_bytes());
    }
    bytes
}

/// Deserialize an embedding vector from bytes.
pub fn embedding_from_bytes(bytes: &[u8]) -> Vec<f32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cosine_similarity_identical() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![1.0, 0.0, 0.0];
        let sim = cosine_similarity(&a, &b);
        assert!((sim - 1.0).abs() < 1e-6);
    }

    #[test]
    fn test_cosine_similarity_orthogonal() {
        let a = vec![1.0, 0.0];
        let b = vec![0.0, 1.0];
        let sim = cosine_similarity(&a, &b);
        assert!(sim.abs() < 1e-6);
    }

    #[test]
    fn test_cosine_similarity_opposite() {
        let a = vec![1.0, 0.0];
        let b = vec![-1.0, 0.0];
        let sim = cosine_similarity(&a, &b);
        assert!((sim + 1.0).abs() < 1e-6);
    }

    #[test]
    fn test_cosine_similarity_real_vectors() {
        let a = vec![0.1, 0.2, 0.3, 0.4];
        let b = vec![0.1, 0.2, 0.3, 0.4];
        let sim = cosine_similarity(&a, &b);
        assert!((sim - 1.0).abs() < 1e-5);

        let c = vec![0.4, 0.3, 0.2, 0.1];
        let sim2 = cosine_similarity(&a, &c);
        assert!(sim2 > 0.0 && sim2 < 1.0); // Similar but not identical
    }

    #[test]
    fn test_cosine_similarity_empty() {
        let sim = cosine_similarity(&[], &[]);
        assert_eq!(sim, 0.0);
    }

    #[test]
    fn test_cosine_similarity_length_mismatch() {
        let a = vec![1.0, 2.0];
        let b = vec![1.0, 2.0, 3.0];
        let sim = cosine_similarity(&a, &b);
        assert_eq!(sim, 0.0);
    }

    #[test]
    fn test_embedding_roundtrip() {
        let embedding = vec![0.1, -0.5, 1.23456, 0.0, -1e10, 1e10];
        let bytes = embedding_to_bytes(&embedding);
        let recovered = embedding_from_bytes(&bytes);
        assert_eq!(embedding.len(), recovered.len());
        for (a, b) in embedding.iter().zip(recovered.iter()) {
            assert!((a - b).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn test_embedding_bytes_empty() {
        let bytes = embedding_to_bytes(&[]);
        assert!(bytes.is_empty());
        let recovered = embedding_from_bytes(&bytes);
        assert!(recovered.is_empty());
    }

    #[test]
    fn test_infer_dimensions() {
        assert_eq!(infer_dimensions("text-embedding-3-small"), 1536);
        assert_eq!(infer_dimensions("all-MiniLM-L6-v2"), 384);
        assert_eq!(infer_dimensions("nomic-embed-text"), 768);
        assert_eq!(infer_dimensions("unknown-model"), 1536); // default
    }

    #[test]
    fn test_create_embedding_driver_ollama() {
        // Should succeed even without API key (ollama is local)
        let driver = create_embedding_driver("ollama", "all-MiniLM-L6-v2", "", None);
        assert!(driver.is_ok());
        assert_eq!(driver.unwrap().dimensions(), 384);
    }

    #[test]
    fn test_create_embedding_driver_custom_url_with_v1() {
        // Custom URL already containing /v1 should be used as-is
        let driver = create_embedding_driver(
            "ollama",
            "nomic-embed-text",
            "",
            Some("http://192.168.0.1:11434/v1"),
        );
        assert!(driver.is_ok());
    }

    #[test]
    fn test_create_embedding_driver_custom_url_without_v1() {
        // Custom URL missing /v1 should get it appended for known providers
        let driver = create_embedding_driver(
            "ollama",
            "nomic-embed-text",
            "",
            Some("http://192.168.0.1:11434"),
        );
        assert!(driver.is_ok());
    }

    #[test]
    fn test_create_embedding_driver_custom_url_trailing_slash() {
        // Trailing slash should be trimmed before appending /v1
        let driver = create_embedding_driver(
            "ollama",
            "nomic-embed-text",
            "",
            Some("http://192.168.0.1:11434/"),
        );
        assert!(driver.is_ok());
    }

    // -- input_type / asymmetric models, against a mock provider ------------------------------

    use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Mock {
        /// The JSON body of every request received.
        seen: Arc<Mutex<Vec<serde_json::Value>>>,
        /// Answer 400 "input_type is required" to a request that lacks it.
        needs_input_type: bool,
        dims: usize,
    }

    async fn handler(
        State(m): State<Mock>,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        m.seen.lock().unwrap().push(body.clone());
        if m.needs_input_type && body.get("input_type").is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"message": "'input_type' parameter is required for asymmetric models"})),
            );
        }
        let n = body["input"].as_array().map(|a| a.len()).unwrap_or(1);
        let data: Vec<_> = (0..n)
            .map(|_| serde_json::json!({"embedding": vec![0.5_f32; m.dims]}))
            .collect();
        (StatusCode::OK, Json(serde_json::json!({"data": data})))
    }

    async fn serve(mock: Mock) -> String {
        let app = Router::new().route("/v1/embeddings", post(handler)).with_state(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://127.0.0.1:{port}/v1")
    }

    fn driver(model: &str, base: String) -> OpenAIEmbeddingDriver {
        OpenAIEmbeddingDriver::new(EmbeddingConfig {
            provider: "test".into(),
            model: model.into(),
            api_key: "k".into(),
            base_url: base,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_symmetric_model_sends_no_input_type_and_reports_its_real_dimensions() {
        let mock = Mock { dims: 7, ..Default::default() };
        let base = serve(mock.clone()).await;
        let d = driver("text-embedding-3-small", base);
        assert_eq!(d.dimensions(), 1536, "a guess until the first answer");
        d.embed(&["a"]).await.unwrap();
        assert!(mock.seen.lock().unwrap()[0].get("input_type").is_none());
        assert_eq!(d.dimensions(), 7, "the real vector length replaces the guess");
    }

    #[tokio::test]
    async fn a_known_asymmetric_model_tags_stored_text_passage_and_searches_query() {
        let mock = Mock { dims: 4, ..Default::default() };
        let base = serve(mock.clone()).await;
        let d = driver("nvidia/nemotron-3.5-embed-1b", base);
        assert_eq!(d.dimensions(), 2048);
        d.embed(&["stored"]).await.unwrap();
        d.embed_query("search").await.unwrap();
        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen[0]["input_type"], "passage");
        assert_eq!(seen[1]["input_type"], "query");
    }

    #[tokio::test]
    async fn an_unlisted_asymmetric_model_is_learnt_from_the_providers_refusal() {
        let mock = Mock { dims: 3, needs_input_type: true, ..Default::default() };
        let base = serve(mock.clone()).await;
        let d = driver("acme/some-new-embedder", base);
        let v = d.embed_query("q").await.unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(mock.seen.lock().unwrap().len(), 2, "one refusal, one retry");
        d.embed(&["x"]).await.unwrap();
        assert_eq!(mock.seen.lock().unwrap().len(), 3, "remembered: no second refusal");
        assert_eq!(mock.seen.lock().unwrap()[2]["input_type"], "passage");
    }

    #[tokio::test]
    async fn any_other_failure_is_returned_not_retried() {
        #[derive(Clone)]
        struct Gone;
        async fn gone() -> (StatusCode, &'static str) {
            (StatusCode::GONE, "model has reached its end of life")
        }
        let app = Router::new().route("/v1/embeddings", post(gone)).with_state(Gone);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let d = driver("nvidia/nemotron-3-embed-1b", format!("http://127.0.0.1:{port}/v1"));
        match d.embed(&["a"]).await {
            Err(EmbeddingError::Api { status, message }) => {
                assert_eq!(status, 410);
                assert!(message.contains("end of life"));
            }
            other => panic!("{other:?}"),
        }
    }
}

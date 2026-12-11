//! Provider-neutral API client — every call goes through the `http` host
//! service, never a direct socket.
//!
//! Requests are *unsigned*: the plugin supplies method, URL, headers and
//! body only. The host proxy enforces the manifest's egress allowlist,
//! refuses plugin-supplied `Authorization`/`Host`/`Cookie` headers, and
//! injects `Authorization: Bearer` per the matching `permissions.auth`
//! binding — resolving the declared secret *name* host-side
//! (`host/secrets/<name>` in the dev transport, the vault in production).
//! The plugin therefore never holds token material; a missing credential
//! surfaces as an honest [`ApiError::Host`] auth refusal, which callers
//! report as "platform not configured".

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use crate::host::HostServices;
use crate::wire::HttpRequestSpec;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("host error: {0}")]
    Host(#[from] crate::host::HostError),
    #[error("api {method} {url} returned {status}: {detail}")]
    Api {
        method: String,
        url: String,
        status: u16,
        detail: String,
    },
    #[error("api returned non-JSON body")]
    BadJson,
    #[error("request encode failed: {0}")]
    Encode(String),
}

/// Thin JSON client over [`HostServices::http_request`]. `base_url` is the
/// API origin (e.g. `https://api.x.com`); tests point it at a loopback
/// server through the host's egress policy (`allow_private`).
pub struct ApiClient<H: HostServices> {
    host: Arc<H>,
    base_url: String,
}

impl<H: HostServices> ApiClient<H> {
    pub fn new(host: Arc<H>, base_url: impl Into<String>) -> Self {
        ApiClient {
            host,
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    pub fn host(&self) -> &Arc<H> {
        &self.host
    }

    /// Absolute URL for `path` (path may already carry a query string).
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// GET `path` and decode the JSON body.
    pub async fn get(&self, path: &str) -> Result<Value, ApiError> {
        self.call("GET", path, None).await
    }

    /// GET with explicit query parameters (already-encoded values; the
    /// caller encodes user input — secrets never appear in URLs because the
    /// host proxy owns credential injection).
    pub async fn get_query(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, ApiError> {
        let qs = query
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let sep = if path.contains('?') { "&" } else { "?" };
        self.get(&format!("{path}{sep}{qs}")).await
    }

    /// POST a JSON body and decode the JSON response.
    pub async fn post(&self, path: &str, body: &Value) -> Result<Value, ApiError> {
        self.call("POST", path, Some(body)).await
    }

    /// PUT a JSON (or empty) body.
    pub async fn put(&self, path: &str, body: Option<&Value>) -> Result<Value, ApiError> {
        self.call("PUT", path, body).await
    }

    /// DELETE; many APIs answer 204/empty — returns `Value::Null` then.
    pub async fn delete(&self, path: &str) -> Result<Value, ApiError> {
        self.call("DELETE", path, None).await
    }

    /// Raw call for endpoints that need non-JSON bodies or custom headers
    /// (still unsigned — auth is the host's job).
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: BTreeMap<String, String>,
        body: Option<Vec<u8>>,
    ) -> Result<crate::wire::HttpResponseSpec, ApiError> {
        self.host
            .http_request(&HttpRequestSpec {
                url: self.url(path),
                method: method.to_string(),
                headers,
                body,
                timeout_ms: Some(30_000),
            })
            .await
            .map_err(ApiError::from)
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        let mut headers = BTreeMap::new();
        let body_bytes = if let Some(b) = body {
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            Some(serde_json::to_vec(b).map_err(|e| ApiError::Encode(e.to_string()))?)
        } else {
            None
        };
        let resp = self
            .host
            .http_request(&HttpRequestSpec {
                url: self.url(path),
                method: method.to_string(),
                headers,
                body: body_bytes,
                timeout_ms: Some(30_000),
            })
            .await?;

        let text = String::from_utf8_lossy(&resp.body).to_string();
        if !(200..300).contains(&resp.status) {
            // Most JSON APIs answer {"error": {"message": "…"}} or
            // {"detail": "…"}; keep a bounded excerpt either way.
            let detail = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| {
                    ["/error/message", "/detail", "/message", "/error"]
                        .iter()
                        .find_map(|p| {
                            v.pointer(p).map(|m| match m {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            })
                        })
                })
                .unwrap_or_else(|| text.chars().take(400).collect());
            return Err(ApiError::Api {
                method: method.to_string(),
                url: self.url(path),
                status: resp.status,
                detail,
            });
        }
        if resp.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|_| ApiError::BadJson)
    }
}

/// application/x-www-form-urlencoded percent-encoding (the subset these
/// APIs need: unreserved chars pass through, everything else %XX).
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_leaves_unreserved_and_escapes_the_rest() {
        assert_eq!(encode("aZ09-_.~"), "aZ09-_.~");
        assert_eq!(encode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(encode("q=rust lang"), "q%3Drust%20lang");
    }
}

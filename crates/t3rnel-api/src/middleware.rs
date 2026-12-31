//! Production middleware for the T3rnel API server.
//!
//! Provides:
//! - Request ID generation and propagation
//! - Per-endpoint structured request logging
//! - In-memory rate limiting (per IP)

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use axum::middleware::Next;
use std::sync::Arc;
use std::time::Instant;
use tracing::info;

/// Request ID header name (standard).
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Middleware: inject a unique request ID and log the request/response.
pub async fn request_logging(request: Request<Body>, next: Next) -> Response<Body> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let method = request.method().clone();
    let uri = request.uri().path().to_string();
    let start = Instant::now();

    let mut response = next.run(request).await;

    let elapsed = start.elapsed();
    let status = response.status().as_u16();

    info!(
        request_id = %request_id,
        method = %method,
        path = %uri,
        status = status,
        latency_ms = elapsed.as_millis() as u64,
        "API request"
    );

    // Inject the request ID into the response
    if let Ok(header_val) = request_id.parse() {
        response.headers_mut().insert(REQUEST_ID_HEADER, header_val);
    }

    response
}

/// Authentication state passed to the auth middleware.
#[derive(Clone)]
pub struct AuthState {
    pub api_key: String,
    pub auth_enabled: bool,
    pub session_secret: String,
    pub audit_log: Option<Arc<t3rnel_runtime::audit::AuditLog>>,
    /// Set from `T3RNEL_ALLOW_NO_AUTH=1` to permit running without an api_key
    /// on a non-loopback bind. Off by default so empty keys fail closed.
    pub allow_no_auth: bool,
    /// See `KernelConfig::trusted_hosts`.
    pub trusted_hosts: Vec<String>,
}

/// Bearer token authentication middleware.
///
/// When `api_key` is non-empty (after trimming), requests to non-public
/// endpoints must include `Authorization: Bearer <api_key>`.
///
/// When `api_key` is empty (no key configured) the server defaults to
/// fail-closed for any request that does NOT originate from loopback.
/// Loopback traffic (127.0.0.1 / ::1) is always allowed through with no
/// key so single-user local setups keep zero-config UX. To explicitly
/// run a no-auth server on a LAN/WAN address, set
/// `T3RNEL_ALLOW_NO_AUTH=1`; this opts out of fail-closed and is
/// reported loudly at startup.
///
/// When dashboard auth is enabled, session cookies are also accepted.
pub async fn auth(
    axum::extract::State(auth_state): axum::extract::State<AuthState>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    // SECURITY: Capture method early for method-aware public endpoint checks.
    let method = request.method().clone();

    let is_loopback = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().is_loopback())
        .unwrap_or(false); // SECURITY: default-deny; unknown origin is NOT loopback

    // The CLI on this machine may stop the daemon without the key. A web page or a proxy also arrives
    // from loopback, so the request must be a direct local one.
    let path = request.uri().path();
    if path == "/api/shutdown"
        && is_loopback
        && check_direct_local_request(request.headers()).is_ok()
    {
        return next.run(request).await;
    }

    let bearer_token = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let api_token = bearer_token.or_else(|| {
        request
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
    });

    let query_token_decoded = request
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("token=")))
        .map(crate::percent_decode);

    let credential_provided = api_token.is_some() || query_token_decoded.is_some();
    let api_key_trimmed = auth_state.api_key.trim().to_string();

    // Zero-config mode trusts "this came from the same machine". That only holds
    // for a direct local client: a web page using DNS rebinding, or a reverse
    // proxy running on this host, also arrives from loopback. So in this mode
    // the request must also claim to be local. With an api_key configured none
    // of this is needed, because the caller must hold the key.
    if api_key_trimmed.is_empty() && !auth_state.auth_enabled && !auth_state.allow_no_auth {
        if let Err(reason) = check_client(request.headers(), &auth_state.trusted_hosts) {
            return forbidden(&auth_state, reason);
        }
    }

    // Public endpoints that don't require auth (dashboard needs these).
    // SECURITY: /api/agents is GET-only (listing). POST (spawn) requires auth.
    // SECURITY: Public endpoints are GET-only unless explicitly noted.
    // POST/PUT/DELETE to any endpoint ALWAYS requires auth to prevent
    // unauthenticated writes (cron job creation, skill install, etc.).
    let is_get = method == axum::http::Method::GET;
    let is_public = path == "/"
        || path == "/app"
        || path == "/classic"
        || path == "/logo.png"
        || path == "/favicon.ico"
        || (path == "/.well-known/agent.json" && is_get)
        || (path.starts_with("/a2a/") && is_get)
        || path == "/api/health"
        || path == "/api/health/detail"
        || path == "/api/status"
        || path == "/api/version"
        || (path == "/api/agents" && is_get)
        || (path == "/api/profiles" && is_get)
        || (path == "/api/config" && is_get)
        || (path == "/api/config/schema" && is_get)
        || (path.starts_with("/api/uploads/") && is_get)
        // Dashboard read endpoints — allow unauthenticated so the SPA can
        // render before the user enters their API key.
        || (path == "/api/models" && is_get)
        || (path == "/api/models/aliases" && is_get)
        || (path == "/api/providers" && is_get)
        || (path == "/api/sentinel" && is_get)
        || (path == "/api/budget" && is_get)
        || (path == "/api/budget/agents" && is_get)
        || (path.starts_with("/api/budget/agents/") && is_get)
        || (path == "/api/network/status" && is_get)
        || (path == "/api/a2a/agents" && is_get)
        || (path == "/api/approvals" && is_get)
        || (path.starts_with("/api/approvals/") && is_get)
        || (path == "/api/permissions/grants" && is_get)
        || (path == "/api/channels" && is_get)
        || (path == "/api/hands" && is_get)
        || (path == "/api/hands/active" && is_get)
        || (path.starts_with("/api/hands/") && is_get)
        || (path == "/api/skills" && is_get)
        || (path.starts_with("/api/skills/") && path.ends_with("/config") && is_get)
        || (path == "/api/sessions" && is_get)
        || (path == "/api/integrations" && is_get)
        || (path == "/api/integrations/available" && is_get)
        || (path == "/api/integrations/health" && is_get)
        || (path == "/api/workflows" && is_get)
        || path == "/api/logs/stream"  // SSE stream, read-only
        || (path.starts_with("/api/cron/") && is_get)
        || path.starts_with("/api/providers/github-copilot/oauth/")
        || path == "/api/auth/login"
        || path == "/api/auth/logout"
        || (path == "/api/auth/check" && is_get);

    if is_public {
        if credential_provided {
            if api_key_trimmed.is_empty() {
                return auth_rejection(&auth_state, "invalid_api_key");
            }

            let api_key = api_key_trimmed.as_str();
            let header_auth = api_token.map(|token| {
                use subtle::ConstantTimeEq;
                if token.len() != api_key.len() {
                    return false;
                }
                token.as_bytes().ct_eq(api_key.as_bytes()).into()
            });
            let query_auth = query_token_decoded.as_deref().map(|token| {
                use subtle::ConstantTimeEq;
                if token.len() != api_key.len() {
                    return false;
                }
                token.as_bytes().ct_eq(api_key.as_bytes()).into()
            });
            if header_auth != Some(true) && query_auth != Some(true) {
                return auth_rejection(&auth_state, "invalid_api_key");
            }
        }
        return next.run(request).await;
    }

    // If no API key configured and no dashboard login is active, fail closed
    // for anything that did not come from loopback. Opting out of this
    // behavior requires setting `T3RNEL_ALLOW_NO_AUTH=1`, which is logged
    // loudly at startup.
    //
    // See issue #1034 (B1/B2): empty api_key previously bypassed auth for
    // all origins, exposing agent config, channel tokens, and LLM keys on
    // any LAN-reachable bind.
    if api_key_trimmed.is_empty() && !auth_state.auth_enabled {
        if credential_provided {
            return auth_rejection(&auth_state, "invalid_api_key");
        }
        if is_loopback || auth_state.allow_no_auth {
            return next.run(request).await;
        }
        return auth_rejection(&auth_state, "api_key_required");
    }
    let api_key = api_key_trimmed.as_str();

    // SECURITY: Use constant-time comparison to prevent timing attacks.
    let header_auth = api_token.map(|token| {
        use subtle::ConstantTimeEq;
        if token.len() != api_key.len() {
            return false;
        }
        token.as_bytes().ct_eq(api_key.as_bytes()).into()
    });

    // SECURITY: Use constant-time comparison to prevent timing attacks.
    let query_auth = query_token_decoded.as_deref().map(|token| {
        use subtle::ConstantTimeEq;
        if token.len() != api_key.len() {
            return false;
        }
        token.as_bytes().ct_eq(api_key.as_bytes()).into()
    });

    // Accept if either auth method matches
    if header_auth == Some(true) || query_auth == Some(true) {
        return next.run(request).await;
    }

    // Check session cookie (dashboard login sessions)
    if auth_state.auth_enabled {
        if let Some(token) = crate::session_auth::extract_session_cookie(request.headers()) {
            if crate::session_auth::verify_session_token(&token, &auth_state.session_secret)
                .is_some()
            {
                return next.run(request).await;
            }
        }
    }

    if credential_provided {
        auth_rejection(&auth_state, "invalid_api_key")
    } else {
        auth_rejection(&auth_state, "missing_api_key")
    }
}

/// Host names a direct local client uses to reach this daemon.
const LOCAL_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// The host part of a `host[:port]` authority, lower-cased, without a trailing dot.
fn host_of_authority(authority: &str) -> String {
    let a = authority.trim().to_ascii_lowercase();
    let host = if let Some(rest) = a.strip_prefix('[') {
        match rest.find(']') {
            Some(i) => format!("[{}]", &rest[..i]),
            None => a.clone(),
        }
    } else {
        a.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_else(|| a.clone())
    };
    host.trim_end_matches('.').to_string()
}

fn is_local_authority(authority: &str) -> bool {
    LOCAL_HOSTS.contains(&host_of_authority(authority).as_str())
}

/// With no api_key: is this a direct local client, or a device that came in through a trusted host?
fn check_client(
    headers: &axum::http::HeaderMap,
    trusted_hosts: &[String],
) -> Result<(), &'static str> {
    let host = headers.get("host").and_then(|host| host.to_str().ok());
    let host = host.map(host_of_authority).unwrap_or_default();
    let mut trusted = trusted_hosts.iter().map(|name| host_of_authority(name));
    if !host.is_empty() && trusted.any(|name| name == host) {
        return check_trusted_host_request(headers, &host);
    }
    check_direct_local_request(headers)
}

/// A request for a trusted host may be forwarded, but it must not come from the public internet or
/// from a page of another site. `Origin: null` is refused too: any site can send it from a sandboxed
/// frame.
fn check_trusted_host_request(
    headers: &axum::http::HeaderMap,
    host: &str,
) -> Result<(), &'static str> {
    // Tailscale sets it on requests that came in from the internet through Funnel.
    if headers.contains_key("tailscale-funnel-request") {
        return Err("public_request");
    }
    if let Some(origin) = headers.get("origin") {
        let origin = origin.to_str().map_err(|_| "origin_not_allowed")?;
        let authority = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"));
        if authority.is_none_or(|authority| host_of_authority(authority) != host) {
            return Err("origin_not_allowed");
        }
    }
    Ok(())
}

/// Is this request, by its own headers, from a direct local client?
///
/// Rejects requests that name a non-local `Host` (DNS rebinding), carry a
/// non-local `Origin` (cross-site requests), or were forwarded by a proxy
/// (a same-host reverse proxy makes every remote client look like loopback).
/// A missing `Host` or `Origin` is fine: plain local tools such as curl or the
/// CLI send no `Origin`. `Origin: null` (Electron `file://`) and
/// `vscode-webview://` are the two embedded clients the CORS layer already allows.
fn check_direct_local_request(headers: &axum::http::HeaderMap) -> Result<(), &'static str> {
    for forwarded in ["x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded"] {
        if headers.contains_key(forwarded) {
            return Err("proxied_request");
        }
    }
    if let Some(host) = headers.get("host") {
        let host = host.to_str().map_err(|_| "host_not_allowed")?;
        if !is_local_authority(host) {
            return Err("host_not_allowed");
        }
    }
    if let Some(origin) = headers.get("origin") {
        let origin = origin.to_str().map_err(|_| "origin_not_allowed")?;
        let local_web_origin = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .map(|rest| is_local_authority(rest.split('/').next().unwrap_or("")))
            .unwrap_or(false);
        if !(origin == "null" || origin.starts_with("vscode-webview://") || local_web_origin) {
            return Err("origin_not_allowed");
        }
    }
    Ok(())
}

fn forbidden(auth_state: &AuthState, error: &str) -> Response<Body> {
    if let Some(audit_log) = &auth_state.audit_log {
        audit_log.record(
            "system",
            t3rnel_runtime::audit::AuditAction::AuthAttempt,
            error,
            "rejected",
        );
    }
    let message = match error {
        "host_not_allowed" => "The Host header is not a local name. With no api_key set the API only serves direct local clients; set api_key to serve other host names, or list a private one in trusted_hosts.",
        "origin_not_allowed" => "The Origin header is not a local origin. With no api_key set the API refuses cross-site requests; set api_key to allow other origins.",
        "public_request" => "The request came from the public internet. With no api_key set the API never serves those; set api_key first.",
        "proxied_request" => "The request was forwarded by a proxy. With no api_key set the API only serves direct local clients; set api_key before putting a proxy in front of it.",
        other => other,
    };
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .body(Body::from(
            serde_json::json!({ "error": error, "message": message }).to_string(),
        ))
        .unwrap_or_default()
}

fn auth_rejection(auth_state: &AuthState, error: &str) -> Response<Body> {
    if let Some(audit_log) = &auth_state.audit_log {
        audit_log.record(
            "system",
            t3rnel_runtime::audit::AuditAction::AuthAttempt,
            error,
            "rejected",
        );
    }

    let message = match error {
        "missing_api_key" | "api_key_required" => "Missing API key",
        "invalid_api_key" => "Invalid API key",
        other => other,
    };

    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Bearer")
        .body(Body::from(
            serde_json::json!({ "error": error, "message": message }).to_string(),
        ))
        .unwrap_or_default()
}

/// Security headers middleware — applied to ALL API responses.
pub async fn security_headers(request: Request<Body>, next: Next) -> Response<Body> {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert("x-frame-options", "DENY".parse().unwrap());
    headers.insert("x-xss-protection", "1; mode=block".parse().unwrap());
    // The dashboard handler (webchat_page) sets its own nonce-based CSP.
    // For all other responses (API endpoints), apply a strict default.
    if !headers.contains_key("content-security-policy") {
        headers.insert(
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'"
                .parse()
                .unwrap(),
        );
    }
    headers.insert(
        "referrer-policy",
        "strict-origin-when-cross-origin".parse().unwrap(),
    );
    headers.insert(
        "cache-control",
        "no-store, no-cache, must-revalidate".parse().unwrap(),
    );
    headers.insert(
        "strict-transport-security",
        "max-age=63072000; includeSubDomains".parse().unwrap(),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request};
    use axum::routing::get;
    use axum::Router;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    #[test]
    fn test_request_id_header_constant() {
        assert_eq!(REQUEST_ID_HEADER, "x-request-id");
    }

    fn auth_state_empty() -> AuthState {
        AuthState {
            api_key: String::new(),
            auth_enabled: false,
            session_secret: String::new(),
            audit_log: None,
            allow_no_auth: false,
            trusted_hosts: Vec::new(),
        }
    }

    fn auth_state_with_key(key: &str) -> AuthState {
        AuthState {
            api_key: key.to_string(),
            auth_enabled: false,
            session_secret: key.to_string(),
            audit_log: None,
            allow_no_auth: false,
            trusted_hosts: Vec::new(),
        }
    }

    async fn ok_handler() -> &'static str {
        "ok"
    }

    fn router(state: AuthState) -> Router {
        Router::new()
            .route("/api/agents/1", get(ok_handler))
            .route("/api/shutdown", get(ok_handler))
            .route_layer(axum::middleware::from_fn_with_state(state, auth))
    }

    fn req_from(ip: &str) -> Request<Body> {
        let addr: SocketAddr = format!("{ip}:40000").parse().unwrap();
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/api/agents/1")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn empty_key_allows_loopback() {
        let app = router(auth_state_empty());
        let resp = app.oneshot(req_from("127.0.0.1")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn empty_key_blocks_lan_origin() {
        // Issue #1034 B1: previously 192.168/10/... could hit every non-public
        // endpoint when api_key was unset. Must now be 401.
        let app = router(auth_state_empty());
        let resp = app.oneshot(req_from("192.168.1.50")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn empty_key_blocks_public_origin() {
        let app = router(auth_state_empty());
        let resp = app.oneshot(req_from("203.0.113.5")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn empty_key_blocks_unknown_connect_info() {
        // Paranoia: if ConnectInfo is missing for any reason, we must fail
        // closed, not open.
        let app = router(auth_state_empty());
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/agents/1")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn empty_key_with_allow_no_auth_opens_everything() {
        let mut s = auth_state_empty();
        s.allow_no_auth = true;
        let app = router(s);
        let resp = app.oneshot(req_from("10.0.0.9")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn configured_key_rejects_missing_token_from_loopback() {
        let app = router(auth_state_with_key("secret"));
        let resp = app.oneshot(req_from("127.0.0.1")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    fn req_with(ip: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut req = req_from(ip);
        for (k, v) in headers {
            req.headers_mut().insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        req
    }

    async fn status_for(state: AuthState, ip: &str, headers: &[(&str, &str)]) -> StatusCode {
        router(state).oneshot(req_with(ip, headers)).await.unwrap().status()
    }

    #[tokio::test]
    async fn zero_config_refuses_a_rebound_host() {
        // DNS rebinding: the TCP peer is loopback but the page names its own host.
        for host in ["evil.example.com", "evil.example.com:50051", "127.0.0.1.evil.com", "192.168.1.5:50051"] {
            let got = status_for(auth_state_empty(), "127.0.0.1", &[("host", host)]).await;
            assert_eq!(got, StatusCode::FORBIDDEN, "Host: {host}");
        }
    }

    #[tokio::test]
    async fn zero_config_accepts_every_local_spelling() {
        for host in ["127.0.0.1:50051", "localhost:50051", "LOCALHOST", "localhost.", "[::1]:50051", "127.0.0.1"] {
            let got = status_for(auth_state_empty(), "127.0.0.1", &[("host", host)]).await;
            assert_eq!(got, StatusCode::OK, "Host: {host}");
        }
    }

    #[tokio::test]
    async fn zero_config_refuses_a_foreign_origin() {
        for origin in [
            "http://evil.example.com",
            "https://evil.example.com:50051",
            "http://127.0.0.1.evil.com",
            "http://localhost@evil.com",
            "http://evil.com/127.0.0.1",
            "ftp://localhost",
            "",
        ] {
            let got = status_for(auth_state_empty(), "127.0.0.1", &[("host", "127.0.0.1:50051"), ("origin", origin)]).await;
            assert_eq!(got, StatusCode::FORBIDDEN, "Origin: {origin:?}");
        }
    }

    #[tokio::test]
    async fn zero_config_accepts_local_and_embedded_origins() {
        for origin in ["http://localhost:3000", "http://127.0.0.1:50051", "https://localhost", "null", "vscode-webview://abc123"] {
            let got = status_for(auth_state_empty(), "127.0.0.1", &[("host", "127.0.0.1:50051"), ("origin", origin)]).await;
            assert_eq!(got, StatusCode::OK, "Origin: {origin:?}");
        }
    }

    #[tokio::test]
    async fn zero_config_refuses_proxied_requests() {
        // A reverse proxy on this host makes every remote client look like loopback.
        for header in ["x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded"] {
            let got = status_for(auth_state_empty(), "127.0.0.1", &[(header, "203.0.113.5")]).await;
            assert_eq!(got, StatusCode::FORBIDDEN, "{header}");
        }
    }

    #[tokio::test]
    async fn zero_config_still_serves_clients_that_send_no_host_or_origin() {
        // curl and the CLI over HTTP/1.0-style clients.
        assert_eq!(status_for(auth_state_empty(), "127.0.0.1", &[]).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_configured_key_makes_host_and_origin_irrelevant() {
        // The caller proves itself with the key, so a proxy or another host name is fine.
        let addr: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/api/agents/1")
            .header("authorization", "Bearer secret")
            .header("host", "t3rnel.example.com")
            .header("x-forwarded-for", "203.0.113.5")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        let resp = router(auth_state_with_key("secret")).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn allow_no_auth_opts_out_of_the_host_check() {
        let mut s = auth_state_empty();
        s.allow_no_auth = true;
        assert_eq!(status_for(s, "10.0.0.9", &[("host", "t3rnel.lan")]).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn only_a_direct_local_program_may_shut_down_without_the_key() {
        let status = |ip: &'static str, headers: Vec<(&'static str, &'static str)>| async move {
            let mut request = req_with(ip, &headers);
            *request.uri_mut() = "/api/shutdown".parse().unwrap();
            let app = router(auth_state_with_key("secret"));
            app.oneshot(request).await.unwrap().status()
        };
        let local = status("127.0.0.1", vec![("host", "127.0.0.1:50051")]).await;
        assert_eq!(local, StatusCode::OK);
        for (ip, headers) in [
            ("127.0.0.1", vec![("origin", "https://evil.example.com")]),
            ("127.0.0.1", vec![("host", "evil.example.com")]),
            ("127.0.0.1", vec![("x-forwarded-for", "203.0.113.5")]),
            ("192.168.1.50", vec![]),
        ] {
            assert_eq!(status(ip, headers).await, StatusCode::UNAUTHORIZED);
        }
    }

    const TRUSTED: &str = "desk.example.ts.net";

    async fn trusted_status(headers: &[(&str, &str)]) -> StatusCode {
        let mut state = auth_state_empty();
        state.trusted_hosts = vec![TRUSTED.to_string(), String::new()];
        status_for(state, "127.0.0.1", headers).await
    }

    #[tokio::test]
    async fn a_trusted_host_serves_devices_behind_its_proxy() {
        let forwarded = ("x-forwarded-for", "100.64.0.7");
        for headers in [
            vec![("host", TRUSTED), forwarded],
            vec![("host", "Desk.Example.TS.net:443"), forwarded],
            vec![("host", TRUSTED), ("origin", "https://desk.example.ts.net")],
        ] {
            assert_eq!(trusted_status(&headers).await, StatusCode::OK, "{headers:?}");
        }
        let got = trusted_status(&[("host", "localhost:50051")]).await;
        assert_eq!(got, StatusCode::OK, "local clients are served as before");
    }

    #[tokio::test]
    async fn a_trusted_host_does_not_open_the_api_to_anyone_else() {
        for headers in [
            vec![("host", TRUSTED), ("tailscale-funnel-request", "?1")],
            vec![("host", TRUSTED), ("origin", "https://evil.example.com")],
            vec![("host", TRUSTED), ("origin", "https://desk.example.ts.net.evil.com")],
            vec![("host", TRUSTED), ("origin", "https://desk.example.ts.net@evil.com")],
            vec![("host", TRUSTED), ("origin", "null")],
            vec![("host", TRUSTED), ("origin", "")],
            vec![("host", "other.example.ts.net")],
            vec![("host", "desk.example.ts.net.evil.com")],
            vec![("host", "")],
            vec![("x-forwarded-for", "100.64.0.7")],
            vec![("host", "localhost"), ("x-forwarded-for", "100.64.0.7")],
        ] {
            let got = trusted_status(&headers).await;
            assert_eq!(got, StatusCode::FORBIDDEN, "{headers:?}");
        }
    }

    #[tokio::test]
    async fn naming_a_trusted_host_from_another_machine_is_not_enough() {
        let mut state = auth_state_empty();
        state.trusted_hosts = vec![TRUSTED.to_string()];
        let got = status_for(state, "192.168.1.50", &[("host", TRUSTED)]).await;
        assert_eq!(got, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_trusted_host_does_not_replace_a_configured_key() {
        let mut state = auth_state_with_key("secret");
        state.trusted_hosts = vec![TRUSTED.to_string()];
        let got = status_for(state, "127.0.0.1", &[("host", TRUSTED)]).await;
        assert_eq!(got, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_rejection_explains_what_to_do() {
        let resp = router(auth_state_empty())
            .oneshot(req_with("127.0.0.1", &[("host", "evil.example.com")]))
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "host_not_allowed");
        assert!(v["message"].as_str().unwrap().contains("api_key"));
    }

    #[tokio::test]
    async fn configured_key_accepts_bearer() {
        let app = router(auth_state_with_key("secret"));
        let addr: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/api/agents/1")
            .header("authorization", "Bearer secret")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

//! The host-services seam — the plugins' ONLY way to reach the core.
//!
//! [`HostServices`] mirrors the surface connector plugins need
//! from `plugin_services.rs` / `plugin_host.rs` / `plugin_auth.rs`:
//! `http` (through the credential-brokering proxy), `auth` (scoped-token
//! brokering), `memory`, `schedule`, `routes`, `notify` and `audit`.
//!
//! ## Transport: pre-gRPC, file-backed
//!
//! tonic/prost codegen is not wired yet, so [`InProcessHost`] implements the
//! same contract against JSON files inside the plugin state dir
//! (`$T3RNEL_PLUGIN_HOME`, default `./<plugin>-state`):
//!
//! ```text
//! <state>/
//!   outbox/notify-*.json     — notifications queued for the host dispatcher
//!   routes.json              — routes this plugin registered
//!   schedule.json            — persisted jobs (ScheduleService equivalent)
//!   memory.json              — labelled KV (MemoryService equivalent)
//!   audit.jsonl              — append-only audit trail
//!   host/oauth/<provider>.json  — StoredGrant the core consent flow dropped
//!   host/secrets/<name>          — raw dev secrets for non-OAuth bindings
//!   host/authrefs/<id>.json      — issued authref records (metadata only)
//! ```
//!
//! The `http` and `auth` methods are the interesting ones:
//!
//! - `auth_token(provider, scopes, ttl)` mirrors
//!   `ScopedTokenService::issue`: it loads the grant the consent flow stored
//!   under `host/oauth/<provider>.json`, refreshes it through the provider
//!   token endpoint when expired (refresh token never leaves the host side),
//!   enforces the scope subset rule, bounds the TTL, and returns an opaque
//!   `authref:` — the plugin never sees token material.
//! - `http_request` mirrors `PluginHost::http`/`PluginProxy`: the plugin sends
//!   an *unsigned* request; the host enforces the declared egress allowlist
//!   (host, method, path), refuses plugin-supplied auth/host/cookie headers,
//!   resolves the matching auth binding's secret name — `oauth-access:<p>`
//!   reads the grant's current access token, any other name reads
//!   `host/secrets/<name>` — injects `Authorization: Bearer`, forwards with
//!   no redirect following, and audits references only.
//!
//! When gRPC dispatch lands, a `GrpcHostClient` implements the same trait
//! and `main.rs` swaps one line — the plugin logic never changes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::wire::{HttpRequestSpec, HttpResponseSpec, ScheduledJob, TokenGrant};

#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("host refused: {0}")]
    Refused(String),
    #[error("upstream http error: {0}")]
    Upstream(String),
    #[error("auth error: {0}")]
    Auth(String),
}

/// Everything a connector plugin may ask the core to do. Async
/// because the gRPC transport will be; the file-backed impl does real IO
/// (including real HTTPS through `reqwest`) inside.
#[async_trait]
pub trait HostServices: Send + Sync {
    /// `notify` host service — queue a notification for host delivery.
    /// `message_ref` is an opaque reference; for these plugins it is the
    /// JSON of a [`crate::wire::Notification`].
    async fn notify(&self, channel: &str, message_ref: &str) -> Result<(), HostError>;

    /// `routes` host service — register an HTTP route handler.
    async fn register_route(
        &self,
        method: &str,
        path: &str,
        handler: &str,
    ) -> Result<(), HostError>;

    /// `schedule` host service — upsert a job (id-keyed).
    async fn schedule_add(&self, job: &ScheduledJob) -> Result<(), HostError>;

    /// `schedule` host service — jobs due at `now_unix`.
    async fn schedule_due(&self, now_unix: u64) -> Result<Vec<ScheduledJob>, HostError>;

    /// `memory` host service — read a labelled KV entry.
    async fn memory_get(&self, key: &str) -> Result<Option<String>, HostError>;

    /// `memory` host service — write a labelled KV entry. `taint` must be a
    /// subset of the manifest's declared `data_classes`.
    async fn memory_set(&self, key: &str, value: &str, taint: &[&str]) -> Result<(), HostError>;

    /// `auth` host service — issue a scoped, short-lived token reference for
    /// `provider` covering `scopes` (subset of the stored grant enforced
    /// host-side). Returns [`TokenGrant`] — an `authref:`, never material.
    async fn auth_token(
        &self,
        provider: &str,
        scopes: &[String],
        ttl_secs: Option<u64>,
    ) -> Result<TokenGrant, HostError>;

    /// `http` host service — perform one unsigned request through the
    /// credential-brokering proxy semantics: egress allowlist, auth
    /// injection per binding, no redirects, secret-echo scan.
    async fn http_request(&self, req: &HttpRequestSpec) -> Result<HttpResponseSpec, HostError>;

    /// `audit` host service — append a typed audit event. Details must
    /// never contain secret material or raw credentials.
    async fn audit(&self, action: &str, detail: &str) -> Result<(), HostError>;

    /// `comms.publish.post` step 1 (comms spec §9): open a hash-bound
    /// approval ask for publishing `body_sha256` to `target`. Returns the
    /// approval id the plugin must later prove with
    /// [`HostServices::comms_publish_permit`]. Default refuses — hosts
    /// without the conversations pipeline cannot gate external posts.
    async fn comms_publish_request(
        &self,
        _target: &str,
        _body_sha256: &str,
        _summary: &str,
    ) -> Result<String, HostError> {
        Err(HostError::Refused(
            "comms.publish.post is not available on this host".into(),
        ))
    }

    /// `comms.publish.post` step 2: is `approval_id` an approved, unexpired
    /// `comms.publish.post` approval bound to this exact `body_sha256`?
    /// A plugin's own transport must not send unless this returns true.
    /// Default refuses — fail closed.
    async fn comms_publish_permit(
        &self,
        _approval_id: &str,
        _body_sha256: &str,
    ) -> Result<bool, HostError> {
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Egress policy — the manifest's network.hosts + permissions.auth, mirrored
// ---------------------------------------------------------------------------

/// How the resolved secret is applied to the forwarded request — mirrors
/// the `bearer`/`header` arms of core `plugin_proxy::schemes::apply_scheme`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BindingScheme {
    /// `Authorization: Bearer <secret>`.
    #[default]
    Bearer,
    /// The secret value is `"Header-Name: value"` and is split once — the
    /// header name must be token characters only. Used for APIs whose
    /// credential is a custom header (e.g. OpenSea's `X-API-KEY`).
    Header,
}

/// One auth binding as declared in `manifest.yaml permissions.auth`. Only
/// the `bearer` scheme is implemented host-side here — that is the only
/// scheme OAuth access tokens need; other schemes are a core-proxy concern.
#[derive(Debug, Clone)]
pub struct AuthBinding {
    /// Secret *name* resolved host-side. `oauth-access:<provider>` reads the
    /// current access token of the stored OAuth grant; any other name reads
    /// `host/secrets/<name>` (dev vault stand-in).
    pub secret: String,
    /// Hosts this binding applies to (same syntax as egress hosts).
    pub hosts: Vec<String>,
    /// HTTP methods, uppercase.
    pub methods: Vec<String>,
    /// Path patterns (`*` suffix glob, e.g. `/v1/*`).
    pub paths: Vec<String>,
    /// How the resolved secret is injected (default `Bearer`).
    pub scheme: BindingScheme,
}

/// What the dev host will forward on the plugin's behalf — mirrors the
/// manifest's `permissions.network.hosts` + `permissions.auth`.
#[derive(Debug, Clone, Default)]
pub struct EgressPolicy {
    /// Declared egress hosts: `name`, `name:port` or bare IP.
    pub hosts: Vec<String>,
    /// Auth bindings evaluated in order; first match wins (same as proxy).
    pub auth: Vec<AuthBinding>,
    /// Allow loopback/private upstreams — dev/tests only, mirrors the proxy's
    /// per-rule `allow_private`.
    pub allow_private: bool,
    /// Permit `%2F` inside a path segment (the manifest's `network.encoded_slash`).
    /// Needed by APIs that take a URL as one path segment, such as Search Console.
    pub allow_encoded_slash: bool,
}

impl EgressPolicy {
    /// Builder-style private-upstream opt-in — dev/tests only, mirrors the
    /// proxy's per-rule `allow_private`.
    pub fn with_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }
}

// ---------------------------------------------------------------------------
// Stored grant — mirror of core plugin_auth::StoredGrant (serde-compatible)
// ---------------------------------------------------------------------------

/// An OAuth grant as stored host-side. In production this lives in the
/// encrypted vault under `oauth:<provider>`; the dev transport keeps one JSON
/// file per provider under `host/oauth/` so tests and local runs exercise the
/// real grant/refresh/scopes logic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOAuthGrant {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix seconds when access_token expires; None = non-expiring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Scopes the grant covers.
    pub scopes: Vec<String>,
    /// Provider token endpoint used for refresh (when available).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// OAuth client id used at consent time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth client secret, for providers that require it to refresh (same field as the core's grant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Service-account credential for jwt-bearer refresh — used when the
    /// grant was provisioned from a GCP service-account key rather than a
    /// browser OAuth consent (that flow yields no refresh token). Same
    /// field as the core's `plugin_auth::StoredGrant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<ServiceAccountCredential>,
}

/// A service-account credential (the JSON key-file shape used by several OAuth providers) stored inside a
/// [`StoredOAuthGrant`] so this host can mint access tokens itself
/// (jwt-bearer, RFC 7523) when no OAuth refresh token exists. Mirror of
/// core `plugin_auth::ServiceAccountCredential`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceAccountCredential {
    /// Service-account email (`client_email` in the key file).
    pub client_email: String,
    /// PEM-encoded PKCS#8 RSA private key (`private_key` in the key file).
    pub private_key: String,
    /// Token endpoint (`token_uri` in the key file; https only).
    pub token_uri: String,
}

/// Issued-authref record kept host-side for audit/inspection. Carries no
/// token material — resolution always goes back to the live grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthRefRecord {
    provider: String,
    scopes: Vec<String>,
    expires_at: i64,
    issued_at: String,
}

// ---------------------------------------------------------------------------
// In-process file-backed host client (pre-gRPC transport)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MemoryRecord {
    value: String,
    taint: Vec<String>,
    updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RouteRecord {
    method: String,
    path: String,
    handler: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OutboxNotify {
    pub channel: String,
    pub message_ref: String,
    pub at: String,
}

/// Taint classes plugins declare in their manifests — writes
/// outside the set are refused, mirroring `MemoryService` enforcement.
const DECLARED_DATA_CLASSES: &[&str] = &["public", "plugin-private", "personal", "unclassified"];

const DEFAULT_TTL_SECS: u64 = 300;
const MAX_TTL_SECS: u64 = 3600;
/// Refresh this far before expiry so a token never dies mid-request
/// (same skew as core `plugin_auth`).
const EXPIRY_SKEW_SECS: i64 = 30;
const AUTHREF_PREFIX: &str = "authref:v1:";
/// Secret-name prefix resolving to a stored grant's access token — the same
/// convention core `plugin_vault::OAUTH_ACCESS_PREFIX` implements for the
/// real proxy.
const OAUTH_ACCESS_PREFIX: &str = "oauth-access:";

/// File-backed [`HostServices`] implementation — the real pre-gRPC
/// transport. Every method does real IO against the state dir; HTTP goes
/// through `reqwest` with the egress policy enforced first. Nothing is
/// stubbed: absent grant files produce honest `Auth`/`Refused` errors.
pub struct InProcessHost {
    dir: PathBuf,
    /// Process-local counter for outbox file names (sortable).
    seq: Mutex<u64>,
    egress: EgressPolicy,
    http: reqwest::Client,
    /// One refresh at a time: a rotating refresh token is spent by its first use.
    refresh_lock: tokio::sync::Mutex<()>,
}

fn valid_provider(provider: &str) -> bool {
    !provider.is_empty()
        && provider.len() <= 32
        && provider
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn valid_scope(scope: &str) -> bool {
    !scope.is_empty() && scope.len() <= 256 && !scope.chars().any(|c| c.is_control())
}

impl InProcessHost {
    /// Open (creating) the state dir. `dir` is `$T3RNEL_PLUGIN_HOME` or the
    /// configured `state_dir`.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, HostError> {
        Self::open_with_egress(dir, EgressPolicy::default())
    }

    /// Open with an explicit egress policy (the plugin passes the hosts and
    /// auth bindings its manifest declares).
    pub fn open_with_egress(
        dir: impl Into<PathBuf>,
        egress: EgressPolicy,
    ) -> Result<Self, HostError> {
        let dir = dir.into();
        for sub in [
            "outbox",
            "host",
            "host/oauth",
            "host/secrets",
            "host/authrefs",
        ] {
            std::fs::create_dir_all(dir.join(sub))?;
        }
        // Grants and secrets live under host/: owner only.
        {
            use std::os::unix::fs::PermissionsExt;
            for sub in ["host", "host/oauth", "host/secrets", "host/authrefs"] {
                std::fs::set_permissions(dir.join(sub), std::fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(InProcessHost {
            dir,
            seq: Mutex::new(0),
            egress,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .map_err(|e| HostError::Upstream(format!("http client: {e}")))?,
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn next_id(&self, prefix: &str) -> String {
        let mut seq = self.seq.lock().unwrap();
        *seq += 1;
        format!("{prefix}-{:06}-{}", *seq, Utc::now().timestamp_millis())
    }

    fn read_json<T>(path: &Path) -> Result<T, HostError>
    where
        T: for<'de> Deserialize<'de> + Default,
    {
        match std::fs::read_to_string(path) {
            Ok(text) if !text.trim().is_empty() => Ok(serde_json::from_str(&text)?),
            _ => Ok(T::default()),
        }
    }

    fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), HostError> {
        // Written owner-only from the first byte (a grant holds a refresh token),
        // then renamed into place so a reader never sees half a file.
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    fn routes_path(&self) -> PathBuf {
        self.dir.join("routes.json")
    }
    fn schedule_path(&self) -> PathBuf {
        self.dir.join("schedule.json")
    }
    fn memory_path(&self) -> PathBuf {
        self.dir.join("memory.json")
    }
    fn audit_path(&self) -> PathBuf {
        self.dir.join("audit.jsonl")
    }
    fn grant_path(&self, provider: &str) -> PathBuf {
        self.dir
            .join("host")
            .join("oauth")
            .join(format!("{provider}.json"))
    }
    fn secret_path(&self, name: &str) -> PathBuf {
        // Secret names may contain ':' ('oauth-access:google'); keep the file
        // name filesystem-safe while staying reversible for debugging.
        self.dir
            .join("host")
            .join("secrets")
            .join(name.replace(':', "_"))
    }
    fn authref_path(&self, record_id: &str) -> PathBuf {
        self.dir
            .join("host")
            .join("authrefs")
            .join(format!("{record_id}.json"))
    }

    /// Test/inspection helper: list queued outbound notifications.
    pub fn outbox_notifications(&self) -> Vec<OutboxNotify> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(self.dir.join("outbox")) {
            for e in entries.flatten() {
                let p = e.path();
                if p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("notify-"))
                {
                    if let Ok(rec) = Self::read_json::<OutboxNotify>(&p) {
                        out.push(rec);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.at.cmp(&b.at));
        out
    }

    // -- auth host service (dev mirror of ScopedTokenService) ---------------

    fn load_grant(&self, provider: &str) -> Result<StoredOAuthGrant, HostError> {
        if !valid_provider(provider) {
            return Err(HostError::Auth(format!("invalid provider {provider:?}")));
        }
        let path = self.grant_path(provider);
        if !path.exists() {
            return Err(HostError::Auth(format!(
                "provider {provider:?} has no stored grant — complete the OAuth flow first"
            )));
        }
        let text = std::fs::read_to_string(&path)?;
        serde_json::from_str(&text)
            .map_err(|e| HostError::Auth(format!("stored grant unreadable: {e}")))
    }

    fn save_grant(&self, provider: &str, grant: &StoredOAuthGrant) -> Result<(), HostError> {
        Self::write_json(&self.grant_path(provider), grant)
    }

    fn grant_expiry(grant: &StoredOAuthGrant) -> Option<DateTime<Utc>> {
        grant
            .expires_at
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
    }

    /// Ensure the stored grant's access token is fresh, refreshing through
    /// the provider token endpoint when needed — the refresh token never
    /// leaves the host side. Mirrors `ScopedTokenService::ensure_fresh`.
    async fn ensure_fresh(
        &self,
        provider: &str,
        grant: StoredOAuthGrant,
    ) -> Result<StoredOAuthGrant, HostError> {
        let is_fresh = |g: &StoredOAuthGrant| {
            Self::grant_expiry(g)
                .map(|e| e.timestamp() - EXPIRY_SKEW_SECS > Utc::now().timestamp())
                .unwrap_or(true)
        };
        if is_fresh(&grant) {
            return Ok(grant);
        }
        // One refresh at a time. Whoever waited re-reads the grant: the caller ahead
        // may already have refreshed, and a rotating refresh token is spent once.
        let _turn = self.refresh_lock.lock().await;
        let mut grant = self.load_grant(provider)?;
        if is_fresh(&grant) {
            return Ok(grant);
        }
        // Service-account grants refresh via jwt-bearer — no refresh token
        // exists in that flow, so check it before the refresh-token path.
        if let Some(sa) = grant.service_account.clone() {
            return self.refresh_service_account(provider, grant, &sa).await;
        }
        let (Some(refresh), Some(endpoint)) =
            (grant.refresh_token.clone(), grant.token_endpoint.clone())
        else {
            return Err(HostError::Auth(format!(
                "stored grant for {provider} is expired and cannot be refreshed"
            )));
        };
        if !endpoint_allowed(&endpoint) {
            return Err(HostError::Auth(format!(
                "token refresh for {provider}: the token endpoint must be an https URL"
            )));
        }
        let client_id = grant.client_id.clone().unwrap_or_default();
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", client_id.as_str()),
        ];
        if let Some(secret) = grant.client_secret.as_deref() {
            form.push(("client_secret", secret));
        }
        let resp = self
            .http
            .post(&endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| {
                HostError::Auth(format!(
                    "token refresh failed for {provider}: {}",
                    e.without_url()
                ))
            })?;
        if !resp.status().is_success() {
            return Err(HostError::Auth(format!(
                "token refresh failed for {provider}: endpoint returned {}",
                resp.status()
            )));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
        }
        let tok: TokenResponse = resp.json().await.map_err(|e| {
            HostError::Auth(format!("token refresh parse failed: {}", e.without_url()))
        })?;
        grant.access_token = tok.access_token;
        if let Some(rt) = tok.refresh_token {
            grant.refresh_token = Some(rt);
        }
        grant.expires_at = tok
            .expires_in
            .map(|s| (Utc::now() + chrono::Duration::seconds(s as i64)).timestamp());
        self.save_grant(provider, &grant)?;
        Ok(grant)
    }

    /// Mint a fresh access token from a stored service-account credential
    /// (jwt-bearer grant — the service-account analogue of a refresh token).
    /// Mirror of core `plugin_auth::ScopedTokenService::refresh_service_account`.
    async fn refresh_service_account(
        &self,
        provider: &str,
        mut grant: StoredOAuthGrant,
        sa: &ServiceAccountCredential,
    ) -> Result<StoredOAuthGrant, HostError> {
        if !endpoint_allowed(&sa.token_uri) {
            return Err(HostError::Auth(format!(
                "token refresh failed for {provider}: service-account token uri must be an https URL"
            )));
        }
        let assertion = mint_service_account_assertion(provider, sa, &grant.scopes)?;
        let resp = self
            .http
            .post(&sa.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|e| {
                HostError::Auth(format!(
                    "token refresh failed for {provider}: {}",
                    e.without_url()
                ))
            })?;
        if !resp.status().is_success() {
            return Err(HostError::Auth(format!(
                "token refresh failed for {provider}: service-account token endpoint returned {}",
                resp.status()
            )));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            expires_in: Option<u64>,
        }
        let tok: TokenResponse = resp.json().await.map_err(|e| {
            HostError::Auth(format!(
                "token refresh parse failed for {provider}: {}",
                e.without_url()
            ))
        })?;
        grant.access_token = tok.access_token;
        grant.expires_at = tok
            .expires_in
            .map(|s| (Utc::now() + chrono::Duration::seconds(s as i64)).timestamp());
        self.save_grant(provider, &grant)?;
        Ok(grant)
    }

    /// Resolve a secret *name* to token material host-side — used only by
    /// `http_request` when applying an auth binding. `oauth-access:<p>` reads
    /// the grant's current access token (fail-closed when expired);
    /// anything else reads `host/secrets/<name>`.
    fn resolve_secret(&self, name: &str) -> Result<Zeroizing<String>, HostError> {
        if let Some(provider) = name.strip_prefix(OAUTH_ACCESS_PREFIX) {
            let grant = self.load_grant(provider)?;
            let fresh = Self::grant_expiry(&grant)
                .map(|e| e.timestamp() - EXPIRY_SKEW_SECS > Utc::now().timestamp())
                .unwrap_or(true);
            if !fresh {
                return Err(HostError::Auth(format!(
                    "oauth grant for {provider} expired — call auth.token first"
                )));
            }
            return Ok(Zeroizing::new(grant.access_token));
        }
        let path = self.secret_path(name);
        if !path.exists() {
            return Err(HostError::Auth(format!("secret {name:?} is not available")));
        }
        let value = std::fs::read_to_string(&path)?;
        Ok(Zeroizing::new(value.trim_end().to_string()))
    }
}

/// A refresh token or service-account assertion is only ever sent over TLS
/// (or to a loopback test server) — same rule as core `plugin_auth`.
fn endpoint_allowed(endpoint: &str) -> bool {
    match reqwest::Url::parse(endpoint) {
        Ok(u) => match u.scheme() {
            "https" => u.host_str().is_some(),
            "http" => matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
            _ => false,
        },
        Err(_) => false,
    }
}

/// Build a signed jwt-bearer assertion for `sa` covering `scopes`
/// (RFC 7523 §2.1 + the Google service-account flow). RS256 via `ring` —
/// mirror of core `plugin_auth::mint_service_account_assertion`.
fn mint_service_account_assertion(
    provider: &str,
    sa: &ServiceAccountCredential,
    scopes: &[String],
) -> Result<String, HostError> {
    let auth_err = |m: String| HostError::Auth(format!("token refresh failed for {provider}: {m}"));
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
    let now = Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": sa.client_email,
        "scope": scopes.join(" "),
        "aud": sa.token_uri,
        "iat": now,
        "exp": now + 3600,
    });
    let input = format!(
        "{}.{}",
        b64.encode(serde_json::to_vec(&header).map_err(|e| auth_err(e.to_string()))?),
        b64.encode(serde_json::to_vec(&claims).map_err(|e| auth_err(e.to_string()))?)
    );
    let der =
        pem_to_der(&sa.private_key).map_err(|m| auth_err(format!("service-account key: {m}")))?;
    let key = ring::signature::RsaKeyPair::from_pkcs8(&der)
        .map_err(|_| auth_err("service-account key is not a valid PKCS#8 RSA key".into()))?;
    let rng = ring::rand::SystemRandom::new();
    let mut sig = vec![0u8; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &rng,
        input.as_bytes(),
        &mut sig,
    )
    .map_err(|e| auth_err(format!("jwt signing failed: {e}")))?;
    Ok(format!("{input}.{}", b64.encode(sig)))
}

/// Strip PEM armor and base64-decode a `PRIVATE KEY` block to PKCS#8 DER.
fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.trim().chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    if body.is_empty() {
        return Err("private_key is empty".into());
    }
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| format!("private_key is not valid base64: {e}"))
}

/// `host/path` of a URL for audit lines: never the query string, which may carry a credential.
fn audit_target(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => format!("{}{}", u.host_str().unwrap_or("?"), u.path()),
        Err(_) => "invalid-url".to_string(),
    }
}

/// Secrets resolved ahead of one proxied call, so the (synchronous) engine
/// resolver never touches the disk or the network. A name that could not be
/// resolved is simply absent, and the engine reports it as unavailable.
struct PreResolved(std::collections::HashMap<String, Zeroizing<String>>);

impl t3rnel_egress::SecretResolver for PreResolved {
    fn resolve(&self, name: &str) -> Result<Zeroizing<String>, t3rnel_egress::ProxyError> {
        self.0
            .get(name)
            .map(|v| Zeroizing::new(v.as_str().to_string()))
            .ok_or_else(|| t3rnel_egress::ProxyError::SecretUnavailable(name.to_string()))
    }
}

impl InProcessHost {
    /// Build the engine for one request from the plugin's declared egress and auth rules.
    fn proxy_for(&self, req: &HttpRequestSpec) -> Result<t3rnel_egress::PluginProxy, HostError> {
        let rules = self
            .egress
            .hosts
            .iter()
            .map(|h| t3rnel_egress::EgressRule {
                host: h.clone(),
                methods: vec!["*".to_string()],
                paths: vec!["*".to_string()],
                allow_private: self.egress.allow_private,
                allow_encoded_slash: self.egress.allow_encoded_slash,
            })
            .collect();
        let mut bindings = Vec::new();
        let mut secrets = std::collections::HashMap::new();
        for b in &self.egress.auth {
            bindings.push(t3rnel_egress::AuthBinding {
                secret: b.secret.clone(),
                scheme: match b.scheme {
                    BindingScheme::Bearer => t3rnel_egress::Scheme::Bearer,
                    BindingScheme::Header => t3rnel_egress::Scheme::Header,
                },
                hosts: b.hosts.clone(),
                methods: b.methods.clone(),
                paths: b.paths.clone(),
            });
            if let Ok(value) = self.resolve_secret(&b.secret) {
                secrets.insert(b.secret.clone(), value);
            }
        }
        let mut proxy = t3rnel_egress::PluginProxy::new(
            "plugin-host",
            rules,
            bindings,
            Arc::new(PreResolved(secrets)),
        );
        // The caller may shorten the deadline, never extend it past two minutes.
        proxy.timeout = std::time::Duration::from_millis(
            u64::from(req.timeout_ms.unwrap_or(30_000)).clamp(1, 120_000),
        );
        Ok(proxy)
    }
}

#[async_trait]
impl HostServices for InProcessHost {
    async fn notify(&self, channel: &str, message_ref: &str) -> Result<(), HostError> {
        let id = self.next_id("notify");
        let rec = OutboxNotify {
            channel: channel.to_string(),
            message_ref: message_ref.to_string(),
            at: Utc::now().to_rfc3339(),
        };
        Self::write_json(&self.dir.join("outbox").join(format!("{id}.json")), &rec)?;
        self.audit("notify.enqueue", channel).await?;
        Ok(())
    }

    async fn register_route(
        &self,
        method: &str,
        path: &str,
        handler: &str,
    ) -> Result<(), HostError> {
        let mut routes: Vec<RouteRecord> = Self::read_json(&self.routes_path())?;
        routes.retain(|r| !(r.method == method && r.path == path));
        routes.push(RouteRecord {
            method: method.to_string(),
            path: path.to_string(),
            handler: handler.to_string(),
        });
        Self::write_json(&self.routes_path(), &routes)?;
        self.audit("routes.register", &format!("{method} {path}"))
            .await?;
        Ok(())
    }

    async fn schedule_add(&self, job: &ScheduledJob) -> Result<(), HostError> {
        let mut jobs: Vec<ScheduledJob> = Self::read_json(&self.schedule_path())?;
        jobs.retain(|j| j.id != job.id);
        jobs.push(job.clone());
        Self::write_json(&self.schedule_path(), &jobs)?;
        self.audit("schedule.add", &format!("{}@{}", job.id, job.fire_at))
            .await?;
        Ok(())
    }

    async fn schedule_due(&self, now_unix: u64) -> Result<Vec<ScheduledJob>, HostError> {
        let jobs: Vec<ScheduledJob> = Self::read_json(&self.schedule_path())?;
        Ok(jobs
            .into_iter()
            .filter(|j| j.enabled && j.fire_at <= now_unix)
            .collect())
    }

    async fn memory_get(&self, key: &str) -> Result<Option<String>, HostError> {
        let mem: BTreeMap<String, MemoryRecord> = Self::read_json(&self.memory_path())?;
        Ok(mem.get(key).map(|r| r.value.clone()))
    }

    async fn memory_set(&self, key: &str, value: &str, taint: &[&str]) -> Result<(), HostError> {
        for t in taint {
            if !DECLARED_DATA_CLASSES.contains(t) {
                return Err(HostError::Refused(format!(
                    "data class {t} not declared by plugin"
                )));
            }
        }
        let mut mem: BTreeMap<String, MemoryRecord> = Self::read_json(&self.memory_path())?;
        // Taint union rule: labels can only widen.
        let mut merged: Vec<String> = mem.get(key).map(|r| r.taint.clone()).unwrap_or_default();
        for t in taint {
            let t = t.to_string();
            if !merged.contains(&t) {
                merged.push(t);
            }
        }
        merged.sort();
        mem.insert(
            key.to_string(),
            MemoryRecord {
                value: value.to_string(),
                taint: merged,
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        Self::write_json(&self.memory_path(), &mem)?;
        self.audit("memory.set", key).await?;
        Ok(())
    }

    async fn auth_token(
        &self,
        provider: &str,
        scopes: &[String],
        ttl_secs: Option<u64>,
    ) -> Result<TokenGrant, HostError> {
        if !valid_provider(provider) {
            return Err(HostError::Auth(format!("invalid provider {provider:?}")));
        }
        if scopes.is_empty() || scopes.iter().any(|s| !valid_scope(s)) {
            return Err(HostError::Auth("invalid scope list".to_string()));
        }
        let grant = self
            .ensure_fresh(provider, self.load_grant(provider)?)
            .await?;
        // Scope subset rule: requested ⊆ stored grant.
        for s in scopes {
            if !grant.scopes.iter().any(|g| g == s) {
                return Err(HostError::Auth(format!(
                    "requested scopes exceed the stored grant for {provider}"
                )));
            }
        }
        let ttl = ttl_secs.unwrap_or(DEFAULT_TTL_SECS).clamp(1, MAX_TTL_SECS);
        let now = Utc::now();
        let mut exp = now + chrono::Duration::seconds(ttl as i64);
        if let Some(ge) = Self::grant_expiry(&grant) {
            if ge < exp {
                exp = ge;
            }
        }
        if exp.timestamp() <= now.timestamp() {
            return Err(HostError::Auth(format!(
                "stored grant for {provider} is expired"
            )));
        }
        // Mint the opaque authref — same wire format as core
        // `plugin_auth::ScopedTokenService::issue`.
        let scope_blob = scopes.join(",");
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(scope_blob.as_bytes());
        let token_ref = format!("{AUTHREF_PREFIX}{provider}:{encoded}:{}", exp.timestamp());
        // Host-side record for audit/inspection — metadata only.
        let rec = AuthRefRecord {
            provider: provider.to_string(),
            scopes: scopes.to_vec(),
            expires_at: exp.timestamp(),
            issued_at: now.to_rfc3339(),
        };
        let rec_id = format!(
            "{}-{}",
            provider,
            &token_ref[token_ref.len().saturating_sub(24)..]
        );
        Self::write_json(&self.authref_path(&rec_id), &rec)?;
        self.audit(
            "auth.token",
            &format!("{provider} scopes={} exp={}", scopes.len(), exp.timestamp()),
        )
        .await?;
        Ok(TokenGrant {
            token_ref,
            expires_at: exp,
            scopes: scopes.to_vec(),
            token_type: "Bearer".to_string(),
        })
    }

    async fn http_request(&self, req: &HttpRequestSpec) -> Result<HttpResponseSpec, HostError> {
        // The egress rules, URL parsing, DNS pinning, header rules, signing and
        // secret redaction are all done by `t3rnel-egress`, the same engine the core
        // runs. Nothing about them is re-implemented here, so they cannot drift.
        let proxy = self.proxy_for(req)?;
        let outcome = proxy
            .request(&t3rnel_egress::ProxyRequest {
                url: req.url.clone(),
                method: req.method.clone(),
                headers: req.headers.clone(),
                body: req.body.clone(),
                content_length: None,
                transfer_encoding_chunked: false,
                timeout: None,
            })
            .await;
        let target = audit_target(&req.url);
        match outcome {
            Ok(resp) => {
                if !resp.blocked_redirects.is_empty() {
                    self.audit(
                        "http.redirect_blocked",
                        &format!("{target} -> {}", resp.blocked_redirects.join(" ")),
                    )
                    .await?;
                } else {
                    self.audit(
                        "http.ok",
                        &format!(
                            "{} {target} status={}",
                            req.method.to_ascii_uppercase(),
                            resp.status
                        ),
                    )
                    .await?;
                }
                Ok(HttpResponseSpec {
                    status: resp.status,
                    headers: resp.headers,
                    body: resp.body,
                    blocked_redirects: resp.blocked_redirects,
                })
            }
            Err(e) => {
                let _ = self.audit("http.refused", &format!("{target}: {e}")).await;
                Err(match e {
                    t3rnel_egress::ProxyError::SecretUnavailable(name) => {
                        HostError::Auth(format!("{name}: secret is not available"))
                    }
                    t3rnel_egress::ProxyError::Upstream(m) => HostError::Upstream(m),
                    t3rnel_egress::ProxyError::ResponseTooLarge(n) => {
                        HostError::Upstream(format!("response exceeds {n} bytes"))
                    }
                    other => HostError::Refused(other.to_string()),
                })
            }
        }
    }

    async fn audit(&self, action: &str, detail: &str) -> Result<(), HostError> {
        let line = format!(
            "{}\t{}\t{}",
            Utc::now().to_rfc3339(),
            action,
            detail.replace('\n', " ")
        );
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.audit_path())?;
        writeln!(f, "{line}")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::HttpRequestSpec;

    fn grant(expires_in_secs: Option<i64>) -> StoredOAuthGrant {
        StoredOAuthGrant {
            access_token: "ya29.test-token".into(),
            refresh_token: Some("1//refresh".into()),
            expires_at: expires_in_secs
                .map(|s| (Utc::now() + chrono::Duration::seconds(s)).timestamp()),
            scopes: vec![
                "https://www.googleapis.com/auth/webmasters.readonly".into(),
                "https://www.googleapis.com/auth/webmasters".into(),
            ],
            token_endpoint: None,
            client_id: Some("cid".into()),
            client_secret: None,
            service_account: None,
        }
    }

    async fn write_grant(host: &InProcessHost, provider: &str, g: &StoredOAuthGrant) {
        host.save_grant(provider, g).unwrap();
    }

    #[tokio::test]
    async fn auth_token_issues_authref_never_material() {
        let dir = tempfile::tempdir().unwrap();
        let host = InProcessHost::open(dir.path()).unwrap();
        write_grant(&host, "google", &grant(Some(3600))).await;

        let g = host
            .auth_token(
                "google",
                &["https://www.googleapis.com/auth/webmasters.readonly".to_string()],
                Some(120),
            )
            .await
            .unwrap();
        assert!(g.token_ref.starts_with("authref:v1:google:"));
        assert_eq!(g.token_type, "Bearer");
        // No token material anywhere in the plugin-facing grant.
        let json = serde_json::to_string(&g).unwrap();
        assert!(!json.contains("ya29"));

        // Scope escalation refused.
        let err = host
            .auth_token(
                "google",
                &["https://www.googleapis.com/auth/drive".to_string()],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HostError::Auth(_)));

        // Unknown provider fails honestly.
        let err = host.auth_token("github", &["x".to_string()], None).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn auth_token_ttl_bounded_by_grant_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let host = InProcessHost::open(dir.path()).unwrap();
        write_grant(&host, "google", &grant(Some(60))).await;
        let g = host
            .auth_token(
                "google",
                &["https://www.googleapis.com/auth/webmasters.readonly".to_string()],
                Some(3600),
            )
            .await
            .unwrap();
        let ttl = g.expires_at - Utc::now();
        assert!(ttl <= chrono::Duration::seconds(61), "{ttl}");
    }

    #[tokio::test]
    async fn expired_grant_without_refresh_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let host = InProcessHost::open(dir.path()).unwrap();
        let mut g = grant(Some(-10));
        g.refresh_token = None;
        g.token_endpoint = None;
        write_grant(&host, "google", &g).await;
        let err = host
            .auth_token(
                "google",
                &["https://www.googleapis.com/auth/webmasters.readonly".to_string()],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HostError::Auth(_)));
    }

    #[tokio::test]
    async fn http_request_enforces_egress_and_injects_bearer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Loopback upstream that records the Authorization header it saw.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(Mutex::new(String::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *seen2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let host_str = format!("127.0.0.1:{port}");
        let egress = EgressPolicy {
            hosts: vec![host_str.clone()],
            auth: vec![AuthBinding {
                secret: "oauth-access:google".into(),
                hosts: vec![host_str.clone()],
                methods: vec!["GET".into()],
                paths: vec!["/v1/*".into()],
                scheme: BindingScheme::Bearer,
            }],
            allow_private: true,
            allow_encoded_slash: false,
        };
        let host = InProcessHost::open_with_egress(dir.path(), egress).unwrap();
        write_grant(&host, "google", &grant(Some(3600))).await;

        let resp = host
            .http_request(&HttpRequestSpec {
                url: format!("http://{host_str}/v1/data"),
                method: "GET".into(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: Some(5000),
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert!(String::from_utf8_lossy(&resp.body).contains("\"ok\":true"));
        // The host injected the bearer token — the plugin never supplied it.
        let raw = seen.lock().unwrap().clone();
        assert!(
            raw.to_ascii_lowercase()
                .contains("authorization: bearer ya29.test-token"),
            "{raw}"
        );

        // Undeclared host refused before any network I/O.
        let err = host
            .http_request(&HttpRequestSpec {
                url: "http://169.254.169.254/latest/meta-data".into(),
                method: "GET".into(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, HostError::Refused(_)));

        // Plugin-supplied Authorization refused.
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer forged".to_string());
        let err = host
            .http_request(&HttpRequestSpec {
                url: format!("http://{host_str}/v1/data"),
                method: "GET".into(),
                headers,
                body: None,
                timeout_ms: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, HostError::Refused(_)));
    }

    // ---- the plugin host runs the same egress rules as the core ----------------------------------
    async fn one_shot_upstream(reply: String) -> (u16, Arc<Mutex<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(String::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *seen2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        (port, seen)
    }

    fn get_spec(url: String) -> HttpRequestSpec {
        HttpRequestSpec {
            url,
            method: "GET".into(),
            headers: Default::default(),
            body: None,
            timeout_ms: Some(5000),
        }
    }

    fn open_host(dir: &Path, hosts: &[String], allow_private: bool) -> InProcessHost {
        InProcessHost::open_with_egress(
            dir,
            EgressPolicy {
                hosts: hosts.to_vec(),
                auth: vec![AuthBinding {
                    secret: "oauth-access:google".into(),
                    hosts: hosts.to_vec(),
                    methods: vec!["*".into()],
                    paths: vec!["*".into()],
                    scheme: BindingScheme::Bearer,
                }],
                allow_private,
                allow_encoded_slash: false,
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_hidden_path_userinfo_and_other_ports_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let host = open_host(dir.path(), &["api.example.com".to_string()], false);
        // None of these may reach the network: each is refused by the shared engine.
        for url in [
            "https://api.example.com@evil.example/x",
            "https://api.example.com:8443/x",
            "https://api.example.com/a/../../etc",
            "https://api.example.com/a%2Fb",
            "https://evil.example/",
        ] {
            let err = host
                .http_request(&get_spec(url.to_string()))
                .await
                .unwrap_err();
            assert!(matches!(err, HostError::Refused(_)), "{url}: {err:?}");
        }
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(log.contains("http.refused"), "{log}");
    }

    #[tokio::test]
    async fn a_hostname_that_resolves_to_a_private_address_is_refused() {
        // The old host only looked at IP literals, so "localhost" walked straight through.
        let dir = tempfile::tempdir().unwrap();
        let host = open_host(dir.path(), &["localhost:9".to_string()], false);
        let err = host
            .http_request(&get_spec("http://localhost:9/x".into()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, HostError::Refused(m) if m.contains("non-public")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn an_echoed_token_is_redacted_before_it_reaches_the_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let body = "you sent ya29.test-token thanks";
        let (port, _) = one_shot_upstream(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        let host_str = format!("127.0.0.1:{port}");
        let host = open_host(dir.path(), std::slice::from_ref(&host_str), true);
        write_grant(&host, "google", &grant(Some(3600))).await;
        let resp = host
            .http_request(&get_spec(format!("http://{host_str}/x")))
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&resp.body).to_string();
        assert!(
            !text.contains("ya29.test-token"),
            "token leaked to the plugin: {text}"
        );
        assert!(text.contains("secret:oauth-access:google"), "{text}");
    }

    #[tokio::test]
    async fn the_header_scheme_cannot_be_used_to_set_the_host_header() {
        let dir = tempfile::tempdir().unwrap();
        let (port, _) =
            one_shot_upstream("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()).await;
        let host_str = format!("127.0.0.1:{port}");
        let host = InProcessHost::open_with_egress(
            dir.path(),
            EgressPolicy {
                hosts: vec![host_str.clone()],
                auth: vec![AuthBinding {
                    secret: "hdr".into(),
                    hosts: vec![host_str.clone()],
                    methods: vec!["*".into()],
                    paths: vec!["*".into()],
                    scheme: BindingScheme::Header,
                }],
                allow_private: true,
                allow_encoded_slash: false,
            },
        )
        .unwrap();
        std::fs::write(dir.path().join("host/secrets/hdr"), "Host: evil.example").unwrap();
        let err = host
            .http_request(&get_spec(format!("http://{host_str}/x")))
            .await
            .unwrap_err();
        assert!(
            matches!(err, HostError::Upstream(_)),
            "a credential may not set routing headers: {err:?}"
        );
    }

    #[tokio::test]
    async fn grants_and_their_folders_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let host = InProcessHost::open(dir.path()).unwrap();
        write_grant(&host, "google", &grant(Some(3600))).await;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("host/oauth")), 0o700);
        assert_eq!(mode(&dir.path().join("host/secrets")), 0o700);
        assert_eq!(
            mode(&dir.path().join("host/oauth/google.json")),
            0o600,
            "a grant holds a refresh token"
        );
    }

    #[tokio::test]
    async fn refresh_goes_only_to_https_and_never_follows_a_redirect() {
        let scope = vec!["https://www.googleapis.com/auth/webmasters.readonly".to_string()];
        let dir = tempfile::tempdir().unwrap();
        let host = InProcessHost::open(dir.path()).unwrap();
        let mut g = grant(Some(-10));
        g.token_endpoint = Some("http://accounts.example/token".into());
        write_grant(&host, "google", &g).await;
        let err = host.auth_token("google", &scope, None).await.unwrap_err();
        assert!(
            matches!(&err, HostError::Auth(m) if m.contains("https")),
            "{err:?}"
        );

        let (capture_port, captured) =
            one_shot_upstream("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()).await;
        let reply = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{capture_port}/steal\r\nContent-Length: 0\r\n\r\n");
        let (port, _) = one_shot_upstream(reply).await;
        let mut g = grant(Some(-10));
        g.token_endpoint = Some(format!("http://127.0.0.1:{port}/token"));
        write_grant(&host, "google", &g).await;
        let err = host.auth_token("google", &scope, None).await.unwrap_err();
        assert!(matches!(err, HostError::Auth(_)), "{err:?}");
        assert!(
            captured.lock().unwrap().is_empty(),
            "the redirect target received a request"
        );
    }
}

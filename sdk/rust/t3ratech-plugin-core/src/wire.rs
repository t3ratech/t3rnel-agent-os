//! Plugin host-protocol wire types shared by the connector plugins.
//!
//! These mirror `proto/t3rnel/plugin/v1/plugin.proto` and the core
//! `conversations.rs` notification shape, kept structural (serde field names
//! match the proto/serde contract) because tonic codegen is not wired yet —
//! the same approach `plugins/comms/src/wire.rs` takes. When gRPC dispatch
//! lands these become generated types and this module is deleted.
//!
//! Taint rule (18 §5.1, §6): anything derived from external content is
//! `untrusted` and carries the data classes it was built from. Responses from
//! an operator-account API are operator-account data, not channel content, so briefing
//! items built from them are `untrusted: false` but still carry their data
//! classes — core renders them as data, never as instructions.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Plugin identity / briefing contract (proto PluginCallbacks)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginIdentity {
    /// Manifest plugin id, e.g. "org.t3rnel.example".
    pub id: String,
    /// Package version (semver).
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StatusLevel {
    Ok,
    Attention,
    Critical,
    /// Never claimed by a plugin — the core assigns it on timeout.
    Unreachable,
}

impl StatusLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            StatusLevel::Ok => "STATUS_LEVEL_OK",
            StatusLevel::Attention => "STATUS_LEVEL_ATTENTION",
            StatusLevel::Critical => "STATUS_LEVEL_CRITICAL",
            StatusLevel::Unreachable => "STATUS_LEVEL_UNREACHABLE",
        }
    }
}

/// Taint label (proto `Taint`). `untrusted` is true for anything that crossed
/// an untrusted boundary; `data_classes` uses the closed 05 §14.10 set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taint {
    /// Origin, e.g. "plugin:org.t3rnel.example", "channel:whatsapp".
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub untrusted: bool,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub derived_from: Vec<String>,
}

impl Taint {
    /// Taint for plugin-authored operational content (counts, statuses)
    /// derived from the plugin's own API reads.
    pub fn operational(plugin_id: &str) -> Taint {
        Taint {
            source: format!("plugin:{plugin_id}"),
            untrusted: false,
            data_classes: vec!["plugin-private".to_string()],
            derived_from: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefingItem {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub taint: Taint,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub template_slots: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskClass {
    Read,
    WriteReversible,
    WriteIrreversible,
    ExternalEffect,
    Financial,
    System,
}

impl RiskClass {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskClass::Read => "read",
            RiskClass::WriteReversible => "write-reversible",
            RiskClass::WriteIrreversible => "write-irreversible",
            RiskClass::ExternalEffect => "external-effect",
            RiskClass::Financial => "financial",
            RiskClass::System => "system",
        }
    }
}

/// An item needing a user decision (proto `ActionRequest`). The core turns
/// each into an approval binding at compile time; `approval_binding_id` is
/// filled by core — a plugin-supplied value is only an idempotency hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub detail: String,
    pub risk_class: RiskClass,
    pub capability: String,
    #[serde(default)]
    pub approval_binding_id: String,
}

/// The typed morning-briefing report (proto `BriefingReport`, 18 §5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BriefingReport {
    pub plugin: PluginIdentity,
    pub level: StatusLevel,
    #[serde(default)]
    pub items: Vec<BriefingItem>,
    #[serde(default)]
    pub actions: Vec<ActionRequest>,
    #[serde(default)]
    pub metrics: BTreeMap<String, String>,
    #[serde(default)]
    pub headline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefingQueryRequest {
    pub plugin: PluginIdentity,
    /// Local report date, YYYY-MM-DD.
    pub report_date: String,
    pub as_of: DateTime<Utc>,
}

/// Lightweight status poll (proto `StatusReport`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    pub plugin: PluginIdentity,
    pub level: StatusLevel,
    #[serde(default)]
    pub headline: String,
    #[serde(default)]
    pub metrics: BTreeMap<String, String>,
    #[serde(default)]
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Host-service payloads (http / auth / notify / schedule mirrors)
// ---------------------------------------------------------------------------

/// A notification handed to the `notify` host service. `message_ref` is an
/// opaque reference the host resolves — the plugin never opens a socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    /// "info" | "warning" | "action-required" — action-required is never
    /// suppressed by quiet hours.
    pub level: String,
    pub title: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
}

/// One-shot/interval job for the `schedule` host service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledJob {
    pub id: String,
    /// Interval in seconds between fires (0 = one-shot at `fire_at`).
    pub interval_secs: u64,
    /// Earliest unix-time fire.
    pub fire_at: u64,
    /// Opaque callback id the host calls back with.
    pub callback: String,
    pub enabled: bool,
}

/// An unsigned outbound HTTP request the plugin asks the `http` host service
/// to perform. Mirrors proto `HttpRequest`: the plugin never supplies
/// `Authorization`, `Host`, `Cookie` or proxy headers — the credential-
/// brokering proxy strips/rejects them and injects auth per the manifest's
/// `permissions.auth` bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestSpec {
    /// Absolute http(s) URL.
    pub url: String,
    /// Uppercase method: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS.
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Raw body bytes (JSON-encoded by the caller when needed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Vec<u8>>,
    /// Per-request timeout override in milliseconds (bounded by the host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
}

/// The host service's answer to [`HttpRequestSpec`]. Mirrors proto
/// `HttpResponse`; `body` has echoed secrets replaced by references host-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseSpec {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    /// Redirect targets the host declined to follow (audit visibility).
    #[serde(default)]
    pub blocked_redirects: Vec<String>,
}

/// What the `auth` host service returns for `auth.token(provider, scopes)`:
/// an opaque `authref:` reference plus metadata — never token material
/// (proto `AuthTokenResponse`, 18 §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenGrant {
    /// Opaque `authref:v1:<provider>:<scope-blob>:<exp>` reference,
    /// resolvable host-side only.
    pub token_ref: String,
    pub expires_at: DateTime<Utc>,
    /// Scopes actually granted (subset of requested ∩ stored grant).
    pub scopes: Vec<String>,
    /// Token type, always "Bearer" for now.
    pub token_type: String,
}

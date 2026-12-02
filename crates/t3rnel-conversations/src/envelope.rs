//! The Envelope — the one internal message shape every producer emits
//! (comms spec §4.2). Producers never build platform JSON; they emit an
//! envelope and the pipeline decides where and how it lands.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Current envelope schema version.
pub const ENVELOPE_SCHEMA: u16 = 1;

/// Who produced the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The kernel/core itself.
    Core,
    /// A signed plugin, by plugin id (e.g. "org.t3rnel.social").
    Plugin(String),
    /// An agent, by stable role key or agent id.
    Agent(String),
    /// A telemetry collector unit.
    Telemetry(String),
}

impl Source {
    /// Plugin id when the source is a plugin (for route matching).
    pub fn plugin_id(&self) -> Option<&str> {
        match self {
            Source::Plugin(id) => Some(id),
            _ => None,
        }
    }

    /// Agent/role key when the source is an agent.
    pub fn agent_key(&self) -> Option<&str> {
        match self {
            Source::Agent(key) => Some(key),
            _ => None,
        }
    }
}

/// Message severity, ordered debug < info < warn < error < critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
    Critical = 4,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "critical" | "crit" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// Data class — decides the highest destination ceiling an envelope may
/// reach (OS §05 §14.10, spec §0). Ordered least → most sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataClass {
    Public = 0,
    PluginPrivate = 1,
    Personal = 2,
    Financial = 3,
    CredentialAdjacent = 4,
}

impl DataClass {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "public" => Some(Self::Public),
            "plugin-private" | "plugin_private" => Some(Self::PluginPrivate),
            "personal" => Some(Self::Personal),
            "financial" => Some(Self::Financial),
            "credential-adjacent" | "credential_adjacent" => Some(Self::CredentialAdjacent),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::PluginPrivate => "plugin-private",
            Self::Personal => "personal",
            Self::Financial => "financial",
            Self::CredentialAdjacent => "credential-adjacent",
        }
    }
}

/// How much the content can be trusted (§4.6 step 2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Written by the core itself.
    CoreAuthored,
    /// Written by a plugin or agent under policy.
    #[default]
    PluginAuthored,
    /// Copied from outside (scraped page, chat message, bounty text).
    /// Rendered as quoted data, never as instruction; providers escape it.
    Untrusted,
}

/// A typed, validated outbound link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub label: String,
    pub url: String,
}

/// Reference to bulky payload data — never inline secrets (§4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadRef {
    /// e.g. "memory://records/123", "file:///home/.../out.json".
    pub uri: String,
    /// Optional content hash for integrity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The outbound message envelope (§4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    /// Unique id; also the outbox dedupe key (§4.5).
    pub id: Uuid,
    /// Event schema version.
    pub schema: u16,
    pub source: Source,
    /// e.g. "alert", "job.found", "bounty.claimed", "approval.requested".
    pub kind: String,
    pub severity: Severity,
    /// ≤ 120 chars, plain text.
    pub title: String,
    /// Plain text body; markup is added only by the provider.
    pub body: String,
    #[serde(default)]
    pub links: Vec<Link>,
    /// MUST be set by the producer; the strictest class used by its source
    /// is the floor when unset at emit time.
    pub data_class: DataClass,
    #[serde(default)]
    pub trust: Trust,
    /// Stable key so replies group (e.g. "moltbook:post:123").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_key: Option<String>,
    /// Incremented each time an envelope is caused by another (§6.5).
    #[serde(default)]
    pub origin_hops: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<PayloadRef>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

impl Envelope {
    /// Build a minimal envelope; id/schema/timestamp filled in.
    pub fn new(source: Source, kind: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            schema: ENVELOPE_SCHEMA,
            source,
            kind: kind.into(),
            severity: Severity::Info,
            title: String::new(),
            body: String::new(),
            links: Vec::new(),
            data_class: DataClass::Public,
            trust: Trust::PluginAuthored,
            thread_key: None,
            origin_hops: 0,
            payload_ref: None,
            created_at: Utc::now(),
        }
    }

    /// True when the producer is the core itself.
    pub fn is_core(&self) -> bool {
        matches!(self.source, Source::Core)
    }
}

/// Remove ANSI escape sequences so log/digest text is readable in Slack and
/// signatures normalize. Handles CSI (`ESC [ params final-byte`) and
/// single-char escapes (`ESC <char>`); other bytes pass through.
pub fn strip_ansi(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b {
            i += 1;
            if i < b.len() && b[i] == b'[' {
                i += 1;
                while i < b.len() && !(0x40..=0x7e).contains(&b[i]) {
                    i += 1;
                }
                i += 1;
            } else if i < b.len() {
                i += 1;
            }
            continue;
        }
        let ch_len = utf8_len(b[i]);
        out.push_str(&s[i..(i + ch_len).min(s.len())]);
        i += ch_len;
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

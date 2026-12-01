//! `ChannelDirectory` — the optional extension trait for adapters on
//! platforms that can create/manage channels (comms spec §5.1).
//!
//! Not every platform can (WhatsApp cannot). Directory powers are separate
//! from message powers so `capabilities()` can say exactly what exists.
//! The conversations-core reconciler is the ONLY component allowed to call
//! these mutating methods.

use async_trait::async_trait;

/// A channel/topic/group as the remote platform sees it.
#[derive(Debug, Clone)]
pub struct RemoteChannel {
    /// Platform-native id (Slack `C…`/`G…`, Telegram forum topic id, …).
    pub id: String,
    /// Current display name.
    pub name: String,
    /// "channel" | "private_channel" | "topic" | "group" | "dm".
    pub kind: String,
    /// true = private/invite-only.
    pub is_private: bool,
    /// Bot is a member.
    pub is_member: bool,
    /// Archived on the remote side.
    pub is_archived: bool,
}

/// What the reconciler wants to exist (§5.3 desired state).
#[derive(Debug, Clone)]
pub struct ChannelSpec {
    /// Stable spec key — never the display name (§5.3).
    pub spec_key: String,
    /// Desired channel name.
    pub name: String,
    pub kind: String,
    pub private: bool,
    pub topic: Option<String>,
    /// Namespace guard for plugin-requested channels (§5.3 rule 2).
    pub namespace: Option<String>,
}

/// Reference returned by `ensure_channel`.
#[derive(Debug, Clone)]
pub struct ChannelRef {
    pub id: String,
    pub name: String,
    /// true when the channel pre-existed and was adopted, not created.
    pub adopted: bool,
}

/// One history entry for backfill (§5.8).
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub ts: String,
    pub author: String,
    pub text: String,
    pub thread_ts: Option<String>,
}

/// A channel member (for private-channel visibility audits, §5.1).
#[derive(Debug, Clone)]
pub struct MemberRef {
    pub id: String,
    pub name: String,
    pub is_bot: bool,
}

/// Which powers an adapter actually has.
#[derive(Debug, Clone, Default)]
pub struct Capabilities {
    /// Per-message username/icon override (Slack chat:write.customize).
    pub identity: IdentityMode,
    pub threads: bool,
    /// Edit a previously posted message (approval receipts, §7).
    pub edit: bool,
    /// Interactive buttons (Block Kit / Telegram inline keyboards).
    pub buttons: bool,
    pub private_channels: bool,
    /// Implements ChannelDirectory (can create/list/archive channels).
    pub create_channels: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IdentityMode {
    /// Platform supports per-message display name + icon (Slack).
    PerMessage,
    /// Platform only supports a text prefix (IRC "[handle] …").
    PrefixOnly,
    /// No per-actor identity possible.
    #[default]
    None,
}

/// Directory powers a provider MAY implement (§5.1). All methods are
/// idempotent where the platform allows; the reconciler tolerates
/// `name_taken`-style races by treating them as "adopt".
#[async_trait]
pub trait ChannelDirectory: Send + Sync {
    /// List remote channels (paginated internally; never by page number).
    async fn list_channels(&self) -> Result<Vec<RemoteChannel>, String>;

    /// "Make sure it exists": find by name → adopt, else create.
    /// MUST be idempotent by name (§5.2).
    async fn ensure_channel(&self, spec: &ChannelSpec) -> Result<ChannelRef, String>;

    /// Join a channel the bot is not a member of.
    async fn join(&self, ch: &ChannelRef) -> Result<(), String>;

    /// Archive (never delete) a channel whose spec was removed (§5.4).
    async fn archive(&self, ch: &ChannelRef) -> Result<(), String>;

    /// Rename — keeps history and the ledger spec_key (§11).
    async fn rename(&self, ch: &ChannelRef, new_name: &str) -> Result<(), String>;

    /// Set the channel topic/purpose.
    async fn set_topic(&self, ch: &ChannelRef, topic: &str) -> Result<(), String>;

    /// Recent history for backfill (§5.8).
    async fn history(&self, ch: &ChannelRef, limit: u32) -> Result<Vec<HistoryEntry>, String>;

    /// Members — audits who can read a private channel (§5.5).
    async fn members(&self, ch: &ChannelRef) -> Result<Vec<MemberRef>, String>;

    /// Invite platform user ids into a channel (§5.7 rule 2: the owner is
    /// invited at creation so a private channel is never bot-only). Default
    /// is a no-op for providers without invite semantics.
    async fn invite(&self, _ch: &ChannelRef, _users: &[String]) -> Result<(), String> {
        Ok(())
    }
}

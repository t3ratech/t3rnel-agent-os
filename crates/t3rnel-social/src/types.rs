// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Core vocabulary for the social fabric.
//!
//! Every caller — the growth strategy, comms, a CLI, a future plugin — speaks
//! this vocabulary. Providers translate it into platform calls.

use serde::{Deserialize, Serialize};

// Config-facing types live in t3rnel-types so the kernel can hold them in
// `KernelConfig.social` without depending on this crate.
pub use t3rnel_types::social::{PostClass, SocialAccount, SocialRoute};

/// Lifecycle of a destination record (plan §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DestinationState {
    /// Intent written, not yet attempted.
    Queued,
    /// A provider call is in flight.
    InFlight,
    /// Platform confirmed the post; id/url recorded.
    Published,
    /// Terminal failure before the platform could hold the post.
    Failed,
    /// Sent but unconfirmed — the platform may hold it. Never auto-retried.
    Unconfirmed,
    /// Waiting on a durable timer (scheduled slot, pending progress poll).
    Waiting,
}

/// One row per destination: the same content to three accounts is three
/// destination records sharing one content hash (plan §5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationRecord {
    pub id: String,
    pub content_hash: String,
    pub account_id: String,
    pub platform: String,
    pub provider: Option<String>,
    pub class: PostClass,
    pub state: DestinationState,
    pub scheduled_for: Option<chrono::DateTime<chrono::Utc>>,
    pub attempt_chain: Vec<Attempt>,
    pub platform_post_id: Option<String>,
    pub platform_url: Option<String>,
    pub last_error: Option<String>,
    /// Serialized PostContent, persisted so the scheduler can deliver a
    /// record that was enqueued for a future `scheduled_for` — the queue is
    /// durable, the request is not.
    #[serde(default)]
    pub content_json: Option<serde_json::Value>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// One delivery attempt against one provider for a destination.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attempt {
    pub provider: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub outcome: AttemptOutcome,
    /// Provider-side pending handle carried between progress checks.
    pub pending_data: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    /// Provider accepted; awaiting progress/finalize.
    Accepted,
    /// Terminal success.
    Published,
    /// Terminal failure; error recorded.
    Failed,
    /// Outcome unknown; destination is unconfirmed.
    Unconfirmed,
    /// Refused before any platform call (gate, budget, rate limit).
    Refused,
    /// Failed before the post was submitted: nothing reached the platform.
    NotSent,
}

/// What a read request asks for. Closed vocabulary — providers implement
/// only the kinds they support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadKind {
    /// Account identity/profile status.
    AccountStatus,
    /// Post status by platform id or pending handle.
    PostStatus,
    /// Scheduled queue contents for the account.
    QueueStatus,
    /// The account's own recent posts with their text, time and engagement
    /// counts, where the platform exposes them (Moltbook does). Feeds the
    /// digest's per-source-tag results.
    RecentPosts,
    /// Posts that have comments, newest first (`limit`, optional `cursor`).
    CommentedPosts,
    /// The comments on one post (`post_id`, optional `cursor`).
    PostComments,
    /// Views and engagement for one published post (`post_id`).
    PostMetrics,
    /// The account's notification inbox (`limit`), newest first — comments
    /// and replies on our posts, as the platform reports them.
    Notifications,
    /// Recent posts in one community (`community`, `limit`) — the feed scan
    /// engagement uses to find discussions worth joining.
    Feed,
    /// The communities that exist (`limit`), as bare names.
    Communities,
    /// Public post search (`q`, optional `search_type` TOP|RECENT, `limit`) —
    /// discovery for outbound engagement. Only providers with a search API
    /// implement it; results keep their platform ids so acts can target them.
    Search,
}

/// What an act request does. Closed vocabulary; anything not listed is not
/// a fabric operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActKind {
    /// Publish content (the primary act).
    Publish,
    /// One progress check on accepted pending work.
    CheckProgress,
    /// Finalize after progress reports ready.
    Finalize,
    /// Reconcile unconfirmed destinations against the platform.
    Reconcile,
    /// Reply to a comment (`post_id`, `comment_id`, `message`).
    Reply,
    /// Like or react to a comment (`post_id`, `comment_id`).
    LikeComment,
    /// Like one of our own posts (`post_id`).
    LikePost,
    /// Top-level comment on a post (`post_id`, `content`).
    Comment,
    /// Follow an agent/account (`agent` — name or id).
    Follow,
    /// Join/subscribe to a community (`community`).
    JoinCommunity,
    /// Delete our own post (`post_id`).
    DeleteOwn,
}

#[cfg(test)]
mod kind_serde_tests {
    use super::*;

    #[test]
    fn plugin_kind_strings_parse() {
        for k in [
            "account_status",
            "post_status",
            "queue_status",
            "recent_posts",
            "commented_posts",
            "post_comments",
            "post_metrics",
            "notifications",
            "feed",
            "communities",
        ] {
            let v: ReadKind =
                serde_json::from_value(serde_json::json!(k)).expect(k);
            let _ = v;
        }
        for k in [
            "publish",
            "check_progress",
            "finalize",
            "reconcile",
            "reply",
            "like_comment",
            "like_post",
            "comment",
            "follow",
            "join_community",
            "delete_own",
        ] {
            let v: ActKind = serde_json::from_value(serde_json::json!(k)).expect(k);
            let _ = v;
        }
    }
}

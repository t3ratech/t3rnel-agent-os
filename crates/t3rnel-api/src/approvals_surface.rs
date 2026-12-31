//! Slack approval surface (comms spec §7).
//!
//! Approval asks (`pending_actions` records) are delivered to the configured
//! approvals channel as Block Kit messages with Approve/Reject buttons. A
//! click arrives as an [`InteractiveEvent`] parsed off the Slack Socket Mode
//! connection; every check in §7.3 runs before [`pending_actions::resolve`]
//! is called, and the original message is edited into a receipt with the
//! buttons removed.
//!
//! There is deliberately no agent- or plugin-callable resolve path: agents
//! cannot approve (§7.5) — resolution exists only on authenticated operator
//! surfaces.

use std::sync::{Arc, RwLock};

use serde_json::json;
use tracing::{debug, info, warn};

use t3rnel_channels::slack::SlackAdapter;
use t3rnel_channels::types::InteractiveEvent;
use t3rnel_kernel::kernel::T3rnelKernel;
use t3rnel_runtime::audit::AuditAction;

use crate::pending_actions::{self, PendingAction, PendingKind, APPROVAL_ACTION_PREFIX};

/// The running Slack adapter, registered by `channel_bridge` when the
/// adapter is built so approval delivery and interactive handling can reach
/// `chat.postMessage`/`chat.update` without unwrapping `dyn ChannelAdapter`.
static SLACK_ADAPTER: RwLock<Option<Arc<SlackAdapter>>> = RwLock::new(None);

/// Register the live Slack adapter (called on every bridge build/hot-reload).
pub fn register_slack_adapter(adapter: Arc<SlackAdapter>) {
    if let Ok(mut slot) = SLACK_ADAPTER.write() {
        *slot = Some(adapter);
    }
}

fn slack_adapter() -> Option<Arc<SlackAdapter>> {
    SLACK_ADAPTER.read().ok().and_then(|s| s.clone())
}

fn audit(kernel: &T3rnelKernel, detail: impl Into<String>, outcome: impl Into<String>) {
    kernel.audit_log.record(
        "conversations",
        AuditAction::Conversation,
        detail,
        outcome,
    );
}

/// First 8 hex chars of the action hash — what button `value`s carry.
fn hash_prefix(item: &PendingAction) -> &str {
    item.action_hash.as_deref().unwrap_or("")
}

/// Most characters put in one Slack text block (the platform limit is 3,000).
const SECTION_CHARS: usize = 2800;

/// `text` in pieces of at most `max` characters, split at a line break when
/// there is one in the second half of the piece, never inside a character.
fn text_chunks(text: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest: Vec<char> = text.chars().collect();
    while rest.len() > max {
        let mut cut = max;
        if let Some(nl) = rest[..max].iter().rposition(|c| *c == '\n') {
            if nl > max / 2 {
                cut = nl + 1;
            }
        }
        out.push(rest[..cut].iter().collect());
        rest.drain(..cut);
    }
    out.push(rest.iter().collect());
    out
}

/// Build the Block Kit payload for an approval ask (§7.3 step 2). The body
/// shows exactly what will happen; buttons carry `P-<n>` + hash prefix.
pub fn approval_blocks(item: &PendingAction) -> serde_json::Value {
    let hash8 = &hash_prefix(item)[..8.min(hash_prefix(item).len())];
    let mut fields = vec![
        json!({"type": "mrkdwn", "text": format!("*Ask:* {}", item.id)}),
        json!({"type": "mrkdwn", "text": format!("*Kind:* {}", item.kind.as_str())}),
    ];
    if let Some(agent) = &item.agent {
        fields.push(json!({"type": "mrkdwn", "text": format!("*Agent:* {agent}")}));
    }
    if let Some(risk) = &item.risk {
        fields.push(json!({"type": "mrkdwn", "text": format!("*Risk:* {risk}")}));
    }
    // Slack caps one text block at 3,000 characters, so a long post (the whole
    // post is shown) is split over several blocks rather than cut.
    let mut blocks = vec![json!({"type": "section", "text": {"type": "mrkdwn", "text": format!("*Approval requested — {}*", item.id)}})];
    for chunk in text_chunks(&item.summary, SECTION_CHARS) {
        blocks.push(json!({"type": "section", "text": {"type": "mrkdwn", "text": chunk}}));
    }
    blocks.push(json!({"type": "section", "fields": fields}));
    if let Some(detail_ref) = &item.detail_ref {
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": format!("> {}", detail_ref.replace('\n', "\n> "))},
        }));
    }
    if let Some(cb) = &item.callback {
        blocks.push(json!({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": format!("callback: `{cb}` · hash `{hash8}`…")}],
        }));
    }
    blocks.push(json!({
        "type": "actions",
        "block_id": format!("approval:{}", item.id),
        "elements": [
            {
                "type": "button",
                "style": "primary",
                "action_id": format!("{APPROVAL_ACTION_PREFIX}approve"),
                "value": format!("{}:{}", item.id, hash8),
                "text": {"type": "plain_text", "text": "Approve"},
            },
            {
                "type": "button",
                "style": "danger",
                "action_id": format!("{APPROVAL_ACTION_PREFIX}reject"),
                "value": format!("{}:{}", item.id, hash8),
                "text": {"type": "plain_text", "text": "Reject"},
            },
        ],
    }));
    json!(blocks)
}

/// Deliver an approval ask to the configured Slack approvals channel and
/// record where it was shown. No-op (with an audit note) when Slack or the
/// channel is not configured — the ask remains resolvable elsewhere.
pub async fn maybe_deliver(item: &PendingAction, kernel: &T3rnelKernel) {
    if item.kind != PendingKind::Approval {
        return;
    }
    let Some(channel_name) = kernel.config.conversations.approvals_channel.clone() else {
        return;
    };
    let Some(adapter) = slack_adapter() else {
        debug!("approval {}: no slack adapter, skipping delivery", item.id);
        return;
    };
    let blocks = approval_blocks(item);
    let text = format!("Approval requested — {}: {}", item.id, item.summary);
    match adapter.post_blocks(&channel_name, &text, blocks).await {
        Ok((channel_id, ts)) => {
            let surface = format!("slack:#{}", channel_name);
            let msg_ref = format!("slack:{}:{}", channel_id, ts);
            if let Err(e) = pending_actions::mark_shown(&item.id, &surface, &msg_ref) {
                warn!("approval {}: mark_shown failed: {e}", item.id);
            }
            audit(
                kernel,
                format!("approval.deliver id={} surface={surface} ref={msg_ref}", item.id),
                "delivered",
            );
        }
        Err(e) => {
            warn!("approval {}: slack delivery failed: {e}", item.id);
            audit(
                kernel,
                format!("approval.deliver id={} channel={channel_name}", item.id),
                format!("failed: {e}"),
            );
        }
    }
}

/// Handle one Slack interactive event. Every §7.3 check runs before the
/// pending record is touched; failures are audited and answered with an
/// ephemeral-style receipt update where possible.
pub async fn handle_interactive(ev: InteractiveEvent, kernel: &T3rnelKernel) {
    // Slash commands ride the same Socket Mode interactive channel (§6.4).
    if crate::slash_commands::is_slash(&ev) {
        crate::slash_commands::handle(ev, kernel).await;
        return;
    }
    let Some(rest) = ev.action_id.strip_prefix(APPROVAL_ACTION_PREFIX) else {
        debug!(action = %ev.action_id, "slack interactive: not an approval action");
        return;
    };
    let decision = match rest {
        "approve" => "approve",
        "reject" => "reject",
        other => {
            debug!(action = %other, "slack interactive: unknown approval decision");
            return;
        }
    };
    let Some(adapter) = slack_adapter() else { return };
    let principal = format!("slack:{}", ev.user_id);

    // §7.3.1 — team.id is ours.
    if let Some(expected) = adapter.team_id().await {
        if ev.team_id.as_deref() != Some(expected.as_str()) {
            warn!(user = %ev.user_id, "approval click from foreign team rejected");
            audit(kernel, format!("approval.decide_rejected user={principal} reason=team"), "denied");
            return;
        }
    }

    // §7.3.2 — channel.id is the approvals channel.
    let approvals_channel = kernel.config.conversations.approvals_channel.clone();
    if let Some(name) = approvals_channel.as_deref() {
        match adapter.resolve_channel_id(name).await {
            Ok(id) if id == ev.channel_id => {}
            Ok(_) => {
                audit(kernel, format!("approval.decide_rejected user={principal} reason=channel"), "denied");
                return;
            }
            Err(e) => {
                warn!("approval click: cannot resolve approvals channel: {e}");
                audit(kernel, format!("approval.decide_rejected user={principal} reason=channel_unresolved"), "denied");
                return;
            }
        }
    }

    // §7.3.3 — user.id maps to a principal holding `approver`.
    let grant = kernel
        .config
        .conversations
        .operators
        .get("slack")
        .and_then(|ops| ops.get(&ev.user_id));
    let is_approver = grant
        .map(|g| g.roles.iter().any(|r| r == "approver" || r == "commander"))
        .unwrap_or(false);
    if !is_approver {
        warn!(user = %ev.user_id, "approval click from non-approver rejected");
        audit(kernel, format!("approval.decide_rejected user={principal} reason=not_approver"), "denied");
        return;
    }

    // §7.3.4/5 — value carries `P-<n>:<hash8>`; verify record state + hash.
    let (id, hash8) = match ev.value.split_once(':') {
        Some((i, h)) => (i.to_string(), h.to_string()),
        None => {
            audit(kernel, format!("approval.decide_rejected user={principal} reason=bad_value"), "denied");
            return;
        }
    };
    let item = match pending_actions::get_pending(&id) {
        Some(i) => i,
        None => {
            audit(kernel, format!("approval.decide_rejected id={id} user={principal} reason=unknown"), "denied");
            return;
        }
    };
    let record_hash8 = &hash_prefix(&item)[..8.min(hash_prefix(&item).len())];
    if record_hash8 != hash8 {
        audit(kernel, format!("approval.decide_rejected id={id} user={principal} reason=hash_mismatch"), "denied");
        return;
    }

    // §7.3.6 — policy is re-evaluated now: the approver-role check above ran
    // against the *current* operator table, and bound_principal/self-approval
    // are enforced inside resolve_for_principal.
    match pending_actions::resolve_for_principal(&id, decision, None, &principal) {
        Ok(resolved) => {
            audit(
                kernel,
                format!(
                    "approval.decide id={} decision={} by={} surface=slack",
                    id, decision, principal
                ),
                "decided",
            );
            // §7.3.5 — edit the original message into a receipt, buttons gone.
            if let (Some(ts), Some(reference)) =
                (ev.message_ts.as_deref(), resolved.shown_message_ref.as_deref())
            {
                // shown_message_ref is "slack:<channel_id>:<ts>".
                let parts: Vec<&str> = reference.splitn(3, ':').collect();
                if parts.len() == 3 && parts[2] == ts {
                    let verdict = if resolved.state == pending_actions::PendingState::Approved {
                        "✅ Approved"
                    } else {
                        "❌ Rejected"
                    };
                    let receipt = format!(
                        "{verdict} by <@{}> at {} — ask {} is closed.",
                        ev.user_id,
                        chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
                        id
                    );
                    if let Err(e) = adapter.update_message(parts[1], ts, &receipt).await {
                        warn!("approval {id}: receipt update failed: {e}");
                    }
                }
            }
            info!("approval {id} decided by {principal}");
        }
        Err(e) => {
            audit(
                kernel,
                format!("approval.decide id={id} user={principal} decision={decision}"),
                format!("refused: {e}"),
            );
            debug!("approval {id} resolve refused: {e}");
            // A click on an ask that is already closed (decided elsewhere, expired,
            // withdrawn): show its true state on the card instead of leaving a
            // live-looking button that silently does nothing.
            if let (Some(ts), Some(item)) = (ev.message_ts.as_deref(), pending_actions::get_pending(&id)) {
                if item.state != pending_actions::PendingState::Pending {
                    close_card(&item, &ev.channel_id, ts).await;
                }
            }
        }
    }
}

/// The one-line receipt a closed ask's card is turned into.
pub fn receipt_text(item: &PendingAction) -> String {
    use crate::pending_actions::PendingState as S;
    let verdict = match item.state {
        S::Approved => "✅ Approved",
        S::Rejected => "❌ Rejected",
        S::Expired => "⌛ Expired",
        S::Cancelled => "🚫 Cancelled",
        S::Pending => "⏳ Still waiting",
    };
    let by = match item.decided_by.as_deref() {
        Some(b) if b.starts_with("slack:") => format!(" by <@{}>", &b["slack:".len()..]),
        Some(b) => format!(" by {b}"),
        None => String::new(),
    };
    let at = item
        .decided_at
        .map(|t| format!(" at {}", t.format("%Y-%m-%d %H:%M UTC")))
        .unwrap_or_default();
    let note = item
        .decision_note
        .as_deref()
        .filter(|n| !n.is_empty())
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    format!("{verdict}{by}{at}{note} — ask {} is closed.", item.id)
}

/// Turn the Slack card of a closed ask into a receipt (buttons removed).
/// `reference` is `slack:<channel_id>:<ts>`.
async fn close_card(item: &PendingAction, channel_id: &str, ts: &str) {
    if let Some(adapter) = slack_adapter() {
        if let Err(e) = adapter.update_message(channel_id, ts, &receipt_text(item)).await {
            warn!("approval {}: receipt update failed: {e}", item.id);
        }
    }
}

/// Install the resolution hook: an ask closed through the API, the CLI or by
/// expiry has its Slack card turned into a receipt, so a stale card cannot be
/// clicked. Slack-click decisions update their own card and are skipped here.
pub fn install_resolution_hook() {
    pending_actions::set_resolution_hook(Some(std::sync::Arc::new(move |item: PendingAction| {
        if item.decided_by.as_deref().is_some_and(|b| b.starts_with("slack:")) {
            return;
        }
        let Some(reference) = item.shown_message_ref.clone() else { return };
        let parts: Vec<String> = reference.splitn(3, ':').map(str::to_string).collect();
        if parts.len() != 3 {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                close_card(&item, &parts[1], &parts[2]).await;
            });
        }
    })));
}

/// Re-deliver every pending approval that was never shown (Slack was down when
/// it was raised). Returns how many were delivered. Safe to call repeatedly:
/// an ask that has been shown carries its message reference and is skipped.
pub async fn redeliver_unshown(kernel: &T3rnelKernel) -> usize {
    if slack_adapter().is_none() {
        return 0;
    }
    let mut n = 0;
    for item in pending_actions::list_pending() {
        if item.kind == PendingKind::Approval && item.shown_message_ref.is_none() {
            maybe_deliver(&item, kernel).await;
            if pending_actions::get_pending(&item.id).is_some_and(|i| i.shown_message_ref.is_some()) {
                n += 1;
            }
        }
    }
    n
}

/// Install the pending-actions delivery hook so every new `Approval` ask is
/// pushed to the Slack approvals channel automatically. Called once per
/// bridge build; replaces any previous hook.
pub fn install_delivery_hook(kernel: Arc<T3rnelKernel>) {
    pending_actions::set_delivery_hook(Some(std::sync::Arc::new(move |item| {
        let kernel = kernel.clone();
        tokio::spawn(async move {
            maybe_deliver(&item, &kernel).await;
        });
    })));
}

/// Spawn the interactive-event consumer for the registered Slack adapter.
/// Called once per bridge build; safe to call again after hot-reload (the
/// old task ends when its adapter is dropped).
pub fn spawn_interactive_handler(kernel: Arc<T3rnelKernel>, mut rx: tokio::sync::mpsc::Receiver<InteractiveEvent>) {
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            handle_interactive(ev, &kernel).await;
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_closed_asks_card_says_what_happened_and_who_did_it() {
        use crate::pending_actions::PendingState as S;
        let mut item = PendingAction {
            id: "P-9".into(),
            kind: PendingKind::Approval,
            summary: "s".into(),
            detail_ref: None,
            agent: None,
            callback: None,
            risk: None,
            created_at: chrono::Utc::now(),
            expires_at: None,
            state: S::Rejected,
            decision_note: Some("superseded".into()),
            decided_by: Some("api".into()),
            decided_at: None,
            wa_message_id: None,
            action_hash: None,
            requested_by: None,
            bound_principal: None,
            surface: None,
            shown_message_ref: None,
            policy_snapshot_hash: None,
            hash_alg: None,
        };
        let r = receipt_text(&item);
        assert!(r.starts_with("❌ Rejected by api"), "{r}");
        assert!(r.contains("(superseded)") && r.ends_with("ask P-9 is closed."), "{r}");
        item.state = S::Expired;
        item.decided_by = None;
        item.decision_note = None;
        assert!(receipt_text(&item).starts_with("⌛ Expired —"), "{}", receipt_text(&item));
        item.state = S::Approved;
        item.decided_by = Some("slack:U123".into());
        assert!(receipt_text(&item).contains("by <@U123>"));
    }

    #[test]
    fn a_long_post_is_shown_whole_across_several_blocks() {
        let post = format!("Publish to social:linkedin:x: {}", "Line of the post.\n".repeat(400));
        let chunks = text_chunks(&post, SECTION_CHARS);
        assert!(chunks.len() >= 2, "{}", chunks.len());
        assert!(chunks.iter().all(|c| c.chars().count() <= SECTION_CHARS));
        assert_eq!(chunks.concat(), post, "nothing is lost or repeated");
        // Multi-byte characters are never split.
        let emoji = "é🚀".repeat(3000);
        assert_eq!(text_chunks(&emoji, SECTION_CHARS).concat(), emoji);
        assert_eq!(text_chunks("short", SECTION_CHARS), vec!["short".to_string()]);
    }

    use super::*;
    use crate::pending_actions::PendingKind;

    #[test]
    fn approval_blocks_carry_id_and_hash_prefix_on_both_buttons() {
        // Isolated store: bind_home is process-global, so craft the record
        // directly instead of going through create_pending.
        let item = PendingAction {
            id: "P-7".into(),
            kind: PendingKind::Approval,
            summary: "deploy v1.3 to prod".into(),
            detail_ref: Some("run-42".into()),
            agent: Some("coder".into()),
            callback: Some("approval".into()),
            risk: Some("high".into()),
            created_at: chrono::Utc::now(),
            expires_at: None,
            state: pending_actions::PendingState::Pending,
            decision_note: None,
            decided_by: None,
            decided_at: None,
            wa_message_id: None,
            action_hash: Some("abcdef0123456789".repeat(4)),
            requested_by: None,
            bound_principal: None,
            surface: None,
            shown_message_ref: None,
            policy_snapshot_hash: None,
            hash_alg: None,
        };
        let blocks = approval_blocks(&item);
        let actions = blocks
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["type"] == "actions")
            .expect("actions block");
        let elements = actions["elements"].as_array().unwrap();
        assert_eq!(elements.len(), 2);
        for el in elements {
            assert_eq!(el["value"], "P-7:abcdef01");
        }
        assert_eq!(elements[0]["action_id"], "t3rnel_approval:approve");
        assert_eq!(elements[1]["action_id"], "t3rnel_approval:reject");
    }
}

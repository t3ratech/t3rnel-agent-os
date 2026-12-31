//! Pending-actions ledger — the single list of asks waiting on a human.
//!
//! Every producer (kernel approvals, scripts, agents, sitesmith) registers an
//! item here; the operator resolves it from the dashboard, `./t3rnel-services
//! approvals`, or a WhatsApp reply (`APPROVE P-103`, quoted yes/no, 👍/👎).
//!
//! Persisted as `~/.t3rnel/pending-actions.json` so asks survive restarts.
//! IDs are `P-<n>` short codes allocated monotonically, never reused.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

/// Approvals must expire within a day (OS §05 §14.2, comms spec §7.2).
pub const MAX_PENDING_TTL_SECS: i64 = 86_400;
/// Action-id prefix for Slack Block Kit buttons (comms spec §7.3).
pub const APPROVAL_ACTION_PREFIX: &str = "t3rnel_approval:";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PendingKind {
    Approval,
    Script,
    Sitesmith,
    Agent,
}

impl PendingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Script => "script",
            Self::Sitesmith => "sitesmith",
            Self::Agent => "agent",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PendingState {
    Pending,
    Approved,
    Rejected,
    Expired,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAction {
    pub id: String,
    pub kind: PendingKind,
    pub summary: String,
    #[serde(default)]
    pub detail_ref: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub callback: Option<String>,
    #[serde(default)]
    pub risk: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub state: PendingState,
    #[serde(default)]
    pub decision_note: Option<String>,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub wa_message_id: Option<String>,
    /// Hash (hex, algorithm in `hash_alg`) of the exact action this ask
    /// authorises — capability + arguments. Buttons carry its first 8 hex
    /// chars; a click whose hash does not match decides nothing (comms spec
    /// §7.2/§7.3).
    #[serde(default)]
    pub action_hash: Option<String>,
    /// Plugin/agent id that raised the ask. Never allowed to be the resolver
    /// (self-approval is refused).
    #[serde(default)]
    pub requested_by: Option<String>,
    /// Optional principal allowed to decide (e.g. `slack:U123`). When set,
    /// every resolver surface must match it exactly.
    #[serde(default)]
    pub bound_principal: Option<String>,
    /// Where the ask was shown (e.g. `slack:#sys-approvals`).
    #[serde(default)]
    pub surface: Option<String>,
    /// Platform message reference of the shown ask (`slack:C123:1700.0001`),
    /// used for `chat.update` decision receipts.
    #[serde(default)]
    pub shown_message_ref: Option<String>,
    /// Hash of the policy in force when the ask was raised, for audit.
    #[serde(default)]
    pub policy_snapshot_hash: Option<String>,
    /// Algorithm of `action_hash` and `policy_snapshot_hash`. Records written
    /// before it was noted have none: theirs are SHA-256.
    #[serde(default)]
    pub hash_alg: Option<String>,
}

/// The algorithm new records are hashed with.
pub const HASH_ALG: &str = "sha512";

#[derive(Debug, Default)]
pub struct PendingStore {
    items: Vec<PendingAction>,
    next_seq: u64,
    path: Option<PathBuf>,
}

/// The file a store keeps its items in, under the home it is bound to.
fn store_file(home: &std::path::Path) -> PathBuf {
    home.join("pending-actions.json")
}

/// The process-wide store. It starts unbound and in-memory: it only ever touches a file once a
/// kernel has told it which home it belongs to ([`bind_home`]). A store that opened the real
/// `~/.t3rnel` by itself let every test that raised an approval leave it in the operator's
/// live approvals, and from there in the briefing and in chat prompts.
static STORE: LazyLock<Mutex<PendingStore>> = LazyLock::new(|| Mutex::new(PendingStore::default()));

/// Optional delivery hook fired after an `Approval` ask is created, so the
/// comms surface (Slack buttons, §7) can show it without every producer
/// knowing about chat. The hook must be cheap — it runs inside the creating
/// call; it should spawn its own async work.
pub type DeliveryHook = std::sync::Arc<dyn Fn(PendingAction) + Send + Sync>;
static DELIVERY_HOOK: std::sync::RwLock<Option<DeliveryHook>> = std::sync::RwLock::new(None);

/// Install (or replace) the post-create delivery hook.
pub fn set_delivery_hook(hook: Option<DeliveryHook>) {
    *DELIVERY_HOOK.write().unwrap() = hook;
}

fn fire_delivery_hook(item: &PendingAction) {
    if item.kind != PendingKind::Approval {
        return;
    }
    if let Some(hook) = DELIVERY_HOOK.read().unwrap().clone() {
        hook(item.clone());
    }
}

/// Hook fired when an ask is closed by anything other than a Slack click (an
/// API or CLI decision, an expiry), so the card that is still showing buttons
/// can be turned into a receipt. A card whose ask is closed elsewhere must never
/// keep live buttons: clicking one looks like a bug to the operator.
pub type ResolutionHook = std::sync::Arc<dyn Fn(PendingAction) + Send + Sync>;
static RESOLUTION_HOOK: std::sync::RwLock<Option<ResolutionHook>> = std::sync::RwLock::new(None);

pub fn set_resolution_hook(hook: Option<ResolutionHook>) {
    *RESOLUTION_HOOK.write().unwrap() = hook;
}

fn fire_resolution_hook(item: &PendingAction) {
    if item.kind != PendingKind::Approval {
        return;
    }
    if let Some(hook) = RESOLUTION_HOOK.read().unwrap().clone() {
        hook(item.clone());
    }
}

/// Bind the store to `home`: load what is saved there and keep saving there. The first binding
/// wins; later calls (a second kernel in the same process) leave it where it is.
pub fn bind_home(home: &std::path::Path) {
    STORE.lock().unwrap().bind(store_file(home));
}

impl PendingStore {
    /// Bind to `path` and load it, unless already bound.
    fn bind(&mut self, path: PathBuf) {
        if self.path.is_some() {
            return;
        }
        self.path = Some(path);
        let in_memory = std::mem::take(&mut self.items);
        self.load();
        // Items raised before binding (none in the daemon) are kept, after the saved ones.
        self.items.extend(in_memory);
        self.next_seq = self
            .items
            .iter()
            .filter_map(|i| i.id.strip_prefix("P-").and_then(|n| n.parse::<u64>().ok()))
            .max()
            .unwrap_or(self.next_seq);
    }

    /// Mark every pending item whose time has passed as expired. True when any changed.
    fn sweep_expired(&mut self) -> bool {
        let now = Utc::now();
        let mut changed = false;
        for item in &mut self.items {
            if item.state == PendingState::Pending && item.expires_at.is_some_and(|e| e <= now) {
                item.state = PendingState::Expired;
                changed = true;
                fire_resolution_hook(item);
            }
        }
        changed
    }

    fn load(&mut self) {
        let Some(path) = &self.path else { return };
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(items) = serde_json::from_str::<Vec<PendingAction>>(&text) {
                self.next_seq = items
                    .iter()
                    .filter_map(|i| i.id.strip_prefix("P-").and_then(|n| n.parse::<u64>().ok()))
                    .max()
                    .unwrap_or(0)
                    + 1;
                self.items = items;
            }
        }
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&self.items) {
            let _ = std::fs::write(path, json);
        }
    }

    /// What still waits for a decision. Callers sweep first, so nothing past its time is here.
    pub fn list(&self) -> Vec<PendingAction> {
        self.items
            .iter()
            .filter(|i| i.state == PendingState::Pending)
            .cloned()
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<PendingAction> {
        self.items
            .iter()
            .find(|i| i.id.eq_ignore_ascii_case(id))
            .cloned()
    }

    pub fn create(&mut self, mut item: PendingAction) -> PendingAction {
        self.next_seq += 1;
        item.id = format!("P-{}", self.next_seq);
        if item.state != PendingState::Pending {
            item.state = PendingState::Pending;
        }
        // Approval asks always expire (comms spec §7.2) even when a caller
        // bypassed `create_pending` and built the record directly.
        if item.kind == PendingKind::Approval && item.expires_at.is_none() {
            item.expires_at =
                Some(item.created_at + chrono::Duration::seconds(MAX_PENDING_TTL_SECS));
        }
        self.items.push(item.clone());
        self.save();
        item
    }

    /// Principal-bound resolution (comms spec §7.3/§7.5): bound principal must
    /// match, and neither `requested_by` nor `agent` may decide its own ask.
    pub fn resolve_for_principal(
        &mut self,
        id: &str,
        decision: &str,
        note: Option<String>,
        principal: &str,
    ) -> Result<PendingAction, String> {
        let item = self
            .items
            .iter()
            .find(|i| i.id.eq_ignore_ascii_case(id))
            .cloned()
            .ok_or_else(|| format!("no pending item {id}"))?;
        if let Some(bound) = item.bound_principal.as_deref() {
            if bound != principal {
                return Err(format!(
                    "{id} is bound to principal {bound}; {principal} may not decide it"
                ));
            }
        }
        for requester in [&item.requested_by, &item.agent].into_iter().flatten() {
            if requester == principal || principal.ends_with(&format!(":{requester}")) {
                return Err(format!("{principal} raised this ask and may not resolve it"));
            }
        }
        let state = match decision {
            "approve" | "approved" | "yes" => PendingState::Approved,
            "reject" | "rejected" | "no" => PendingState::Rejected,
            "cancel" | "cancelled" => PendingState::Cancelled,
            other => {
                return Err(format!(
                    "unknown decision {other:?}; use approve|reject|cancel"
                ))
            }
        };
        self.resolve(id, state, note, principal)
    }

    /// Resolve a pending item. Returns the updated record, or an error string
    /// when the id is unknown or already resolved (idempotent-safe: callers
    /// distinguish "already" from "not found").
    pub fn resolve(
        &mut self,
        id: &str,
        decision: PendingState,
        note: Option<String>,
        decided_by: &str,
    ) -> Result<PendingAction, String> {
        if !matches!(
            decision,
            PendingState::Approved | PendingState::Rejected | PendingState::Cancelled
        ) {
            return Err("decision must be approved, rejected or cancelled".into());
        }
        let now = Utc::now();
        let expired = {
            let item = self
                .items
                .iter_mut()
                .find(|i| i.id.eq_ignore_ascii_case(id))
                .ok_or_else(|| format!("no pending item {id}"))?;
            if item.state != PendingState::Pending {
                return Err(format!(
                    "{} is already {}",
                    item.id,
                    state_name(&item.state)
                ));
            }
            if item.expires_at.map(|e| e <= now).unwrap_or(false) {
                item.state = PendingState::Expired;
                true
            } else {
                item.state = decision;
                item.decision_note = note;
                item.decided_by = Some(decided_by.to_string());
                item.decided_at = Some(now);
                false
            }
        };
        self.save();
        if expired {
            return Err(format!("{id} has expired"));
        }
        Ok(self
            .items
            .iter()
            .find(|i| i.id.eq_ignore_ascii_case(id))
            .unwrap()
            .clone())
    }

    pub fn snooze(&mut self, id: &str, secs: i64) -> Result<PendingAction, String> {
        let item = self
            .items
            .iter_mut()
            .find(|i| i.id.eq_ignore_ascii_case(id))
            .ok_or_else(|| format!("no pending item {id}"))?;
        if item.state != PendingState::Pending {
            return Err(format!(
                "{} is already {}",
                item.id,
                state_name(&item.state)
            ));
        }
        let base = item.expires_at.unwrap_or_else(Utc::now);
        item.expires_at = Some(base + chrono::Duration::seconds(secs.max(60)));
        let out = item.clone();
        self.save();
        Ok(out)
    }
}

fn state_name(s: &PendingState) -> &'static str {
    match s {
        PendingState::Pending => "pending",
        PendingState::Approved => "approved",
        PendingState::Rejected => "rejected",
        PendingState::Expired => "expired",
        PendingState::Cancelled => "cancelled",
    }
}

// ---------------------------------------------------------------------------
// Route-facing API used by routes.rs
// ---------------------------------------------------------------------------

pub fn list_pending() -> Vec<PendingAction> {
    let mut store = STORE.lock().unwrap();
    if store.sweep_expired() {
        store.save();
    }
    store.list()
}

pub fn get_pending(id: &str) -> Option<PendingAction> {
    STORE.lock().unwrap().get(id)
}

/// Hash of the exact action an ask authorises. Covers everything that
/// determines what approving *does* — kind, summary, detail reference,
/// callback and requesting agent — so a button minted for one ask can never
/// decide another (comms spec §7.2).
pub fn action_hash_for(
    kind: &PendingKind,
    summary: &str,
    detail_ref: Option<&str>,
    callback: Option<&str>,
    agent: Option<&str>,
) -> String {
    let canonical = serde_json::json!({
        "kind": kind.as_str(),
        "summary": summary,
        "detail_ref": detail_ref.unwrap_or(""),
        "callback": callback.unwrap_or(""),
        "agent": agent.unwrap_or(""),
    });
    let mut h = Sha512::new();
    h.update(canonical.to_string().as_bytes());
    hex::encode(h.finalize())
}

/// Hash of the approval-relevant policy snapshot (operator table + guest
/// policy). Stored on the record so a decision can be audited against the
/// policy that was in force when the ask was raised.
pub fn policy_snapshot_hash(operators: &serde_json::Value, guest_policy: &str) -> String {
    let mut h = Sha512::new();
    h.update(guest_policy.as_bytes());
    h.update(operators.to_string().as_bytes());
    hex::encode(h.finalize())
}

pub fn create_pending(req: CreatePendingRequest) -> PendingAction {
    // Approvals expire within a day; an Approval ask with no explicit TTL
    // gets the maximum, anything longer is clamped (comms spec §7.2).
    let kind = req.kind.clone().unwrap_or(PendingKind::Script);
    let ttl = req
        .ttl_secs
        .map(|s| s.clamp(60, MAX_PENDING_TTL_SECS))
        .or(if kind == PendingKind::Approval {
            Some(MAX_PENDING_TTL_SECS)
        } else {
            None
        });
    let action_hash = action_hash_for(
        &kind,
        &req.summary,
        req.detail_ref.as_deref(),
        req.callback.as_deref(),
        req.agent.as_deref(),
    );
    let item = STORE.lock().unwrap().create(PendingAction {
        id: String::new(),
        kind,
        summary: req.summary,
        detail_ref: req.detail_ref,
        agent: req.agent,
        callback: req.callback,
        risk: req.risk,
        created_at: Utc::now(),
        expires_at: ttl.map(|s| Utc::now() + chrono::Duration::seconds(s)),
        state: PendingState::Pending,
        decision_note: None,
        decided_by: None,
        decided_at: None,
        wa_message_id: req.wa_message_id,
        action_hash: Some(action_hash),
        requested_by: req.requested_by,
        bound_principal: req.bound_principal,
        surface: None,
        shown_message_ref: None,
        policy_snapshot_hash: req.policy_snapshot_hash,
        hash_alg: Some(HASH_ALG.to_string()),
    });
    fire_delivery_hook(&item);
    item
}

/// Record where an ask was shown so a decision can update the original
/// message into a receipt (comms spec §7.3 step 5).
pub fn mark_shown(id: &str, surface: &str, message_ref: &str) -> Result<(), String> {
    let mut store = STORE.lock().unwrap();
    let item = store
        .items
        .iter_mut()
        .find(|i| i.id.eq_ignore_ascii_case(id))
        .ok_or_else(|| format!("no pending item {id}"))?;
    item.surface = Some(surface.to_string());
    item.shown_message_ref = Some(message_ref.to_string());
    store.save();
    Ok(())
}

/// Resolve on behalf of an authenticated principal. Enforces, in order:
/// the record is pending and unexpired, `bound_principal` (when set) matches
/// the principal exactly, the requester can never be the resolver, and the
/// decision is one of approve/reject/cancel. Returns the updated record.
pub fn resolve_for_principal(
    id: &str,
    decision: &str,
    note: Option<String>,
    principal: &str,
) -> Result<PendingAction, String> {
    STORE
        .lock()
        .unwrap()
        .resolve_for_principal(id, decision, note, principal)
}

pub fn resolve_pending(
    id: &str,
    decision: &str,
    note: Option<String>,
    via: &str,
) -> Result<PendingAction, String> {
    let state = match decision {
        "approve" | "approved" | "yes" => PendingState::Approved,
        "reject" | "rejected" | "no" => PendingState::Rejected,
        "cancel" | "cancelled" => PendingState::Cancelled,
        other => {
            return Err(format!(
                "unknown decision {other:?}; use approve|reject|cancel"
            ))
        }
    };
    let resolved = STORE.lock().unwrap().resolve(id, state, note, via)?;
    fire_resolution_hook(&resolved);
    Ok(resolved)
}

pub fn snooze_pending(id: &str, secs: i64) -> Result<PendingAction, String> {
    STORE.lock().unwrap().snooze(id, secs)
}

#[derive(Debug, Deserialize)]
pub struct CreatePendingRequest {
    pub summary: String,
    #[serde(default)]
    pub kind: Option<PendingKind>,
    #[serde(default)]
    pub detail_ref: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub callback: Option<String>,
    #[serde(default)]
    pub risk: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default)]
    pub wa_message_id: Option<String>,
    /// Plugin/agent id raising the ask — recorded, never allowed to resolve.
    #[serde(default)]
    pub requested_by: Option<String>,
    /// Optional principal allowed to decide (e.g. `slack:U123`).
    #[serde(default)]
    pub bound_principal: Option<String>,
    /// Policy snapshot hash captured by the caller at request time.
    #[serde(default)]
    pub policy_snapshot_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResolvePendingRequest {
    pub decision: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub via: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SnoozePendingRequest {
    pub secs: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(summary: &str, expires_in_secs: Option<i64>) -> PendingAction {
        PendingAction {
            id: String::new(),
            kind: PendingKind::Approval,
            summary: summary.into(),
            detail_ref: None,
            agent: None,
            callback: None,
            risk: None,
            created_at: Utc::now(),
            expires_at: expires_in_secs.map(|s| Utc::now() + chrono::Duration::seconds(s)),
            state: PendingState::Pending,
            decision_note: None,
            decided_by: None,
            decided_at: None,
            wa_message_id: None,
            action_hash: None,
            requested_by: None,
            bound_principal: None,
            surface: None,
            shown_message_ref: None,
            policy_snapshot_hash: None,
            hash_alg: None,
        }
    }

    #[test]
    fn a_store_that_was_never_bound_keeps_everything_in_memory() {
        let mut store = PendingStore::default();
        store.create(item("raised by a test", Some(60)));
        assert_eq!(store.list().len(), 1);
        assert!(store.path.is_none(), "an unbound store must not know any file");
    }

    #[test]
    fn a_bound_store_saves_under_its_home_and_a_rebound_one_reads_it_back() {
        let home = tempfile::tempdir().unwrap();
        let mut a = PendingStore::default();
        a.bind(store_file(home.path()));
        let first = a.create(item("one", Some(3600)));
        let mut b = PendingStore::default();
        b.bind(store_file(home.path()));
        assert_eq!(b.list().len(), 1);
        assert_eq!(b.list()[0].summary, "one");
        // The next id continues after the saved ones.
        assert_ne!(b.create(item("two", None)).id, first.id);
    }

    #[test]
    fn the_first_home_a_store_is_bound_to_is_the_one_it_keeps() {
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut store = PendingStore::default();
        store.bind(store_file(one.path()));
        store.bind(store_file(two.path()));
        store.create(item("x", None));
        assert!(store_file(one.path()).is_file());
        assert!(!store_file(two.path()).exists());
    }

    #[test]
    fn an_item_past_its_time_stops_being_listed_and_cannot_be_approved() {
        let mut store = PendingStore::default();
        let stale = store.create(item("old", Some(-5)));
        let live = store.create(item("fresh", Some(600)));
        assert!(store.sweep_expired());
        let listed: Vec<_> = store.list().into_iter().map(|i| i.id).collect();
        assert_eq!(listed, vec![live.id.clone()]);
        let err = store
            .resolve(&stale.id, PendingState::Approved, None, "test")
            .unwrap_err();
        assert!(err.contains("already expired"), "{err}");
        assert!(!store.sweep_expired(), "nothing more to sweep");
    }

    #[test]
    fn asks_are_hashed_with_sha512_and_older_records_still_load() {
        let raised = action_hash_for(&PendingKind::Approval, "s", None, None, None);
        assert_eq!(raised.len(), 128);
        assert_eq!(policy_snapshot_hash(&serde_json::json!({}), "deny").len(), 128);
        let mut record = serde_json::to_value(item("s", None)).unwrap();
        record.as_object_mut().unwrap().remove("hash_alg");
        record["action_hash"] = serde_json::json!("ab".repeat(32));
        let old: PendingAction = serde_json::from_value(record).unwrap();
        assert_eq!(old.hash_alg, None);
        assert_eq!(old.action_hash.unwrap().len(), 64);
    }

    #[test]
    fn action_hash_is_stable_and_covers_the_exact_action() {
        let h1 = action_hash_for(
            &PendingKind::Approval,
            "deploy v1.2",
            Some("detail-1"),
            Some("cb"),
            Some("agent-x"),
        );
        let h2 = action_hash_for(
            &PendingKind::Approval,
            "deploy v1.2",
            Some("detail-1"),
            Some("cb"),
            Some("agent-x"),
        );
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 128);
        // Any change to what approving does changes the hash.
        for changed in [
            action_hash_for(&PendingKind::Approval, "deploy v1.3", Some("detail-1"), Some("cb"), Some("agent-x")),
            action_hash_for(&PendingKind::Approval, "deploy v1.2", Some("detail-2"), Some("cb"), Some("agent-x")),
            action_hash_for(&PendingKind::Approval, "deploy v1.2", Some("detail-1"), Some("cb2"), Some("agent-x")),
            action_hash_for(&PendingKind::Approval, "deploy v1.2", Some("detail-1"), Some("cb"), Some("agent-y")),
            action_hash_for(&PendingKind::Script, "deploy v1.2", Some("detail-1"), Some("cb"), Some("agent-x")),
        ] {
            assert_ne!(h1, changed);
        }
    }

    #[test]
    fn approval_asks_expire_within_a_day_and_clamp_longer_ttls() {
        let mut store = PendingStore::default();
        let a = store.create(item("approval", None));
        assert_eq!(a.kind, PendingKind::Approval);
        let ttl = a.expires_at.unwrap() - a.created_at;
        assert!(ttl <= chrono::Duration::seconds(MAX_PENDING_TTL_SECS) + chrono::Duration::seconds(1));
        assert!(ttl > chrono::Duration::hours(23));

        let req = CreatePendingRequest {
            summary: "long ask".into(),
            kind: Some(PendingKind::Script),
            detail_ref: None,
            agent: None,
            callback: None,
            risk: None,
            ttl_secs: Some(999_999),
            wa_message_id: None,
            requested_by: None,
            bound_principal: None,
            policy_snapshot_hash: None,
        };
        let b = create_pending(req);
        let ttl = b.expires_at.unwrap() - b.created_at;
        assert!(ttl <= chrono::Duration::seconds(MAX_PENDING_TTL_SECS) + chrono::Duration::seconds(1));
    }

    #[test]
    fn bound_principal_and_self_approval_are_enforced() {
        let mut store = PendingStore::default();
        let mut it = item("bound ask", Some(600));
        it.bound_principal = Some("slack:U123".into());
        it.requested_by = Some("plugin:org.test".into());
        let created = store.create(it);

        // Wrong principal refused.
        let err = store
            .resolve_for_principal(&created.id, "approve", None, "slack:U999")
            .unwrap_err();
        assert!(err.contains("bound to principal"), "{err}");
        // Right principal resolves.
        let ok = store
            .resolve_for_principal(&created.id, "approve", None, "slack:U123")
            .unwrap();
        assert_eq!(ok.state, PendingState::Approved);
        assert_eq!(ok.decided_by.as_deref(), Some("slack:U123"));

        // Self-approval refused even for the bound principal.
        let mut store2 = PendingStore::default();
        let mut it2 = item("self ask", Some(600));
        it2.requested_by = Some("slack:U123".into());
        let c2 = store2.create(it2);
        let err = store2
            .resolve_for_principal(&c2.id, "approve", None, "slack:U123")
            .unwrap_err();
        assert!(err.contains("may not resolve"), "{err}");
    }
}

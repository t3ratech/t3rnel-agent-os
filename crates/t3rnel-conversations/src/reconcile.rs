//! Directory reconciler (§5.3): compares desired state (operator config +
//! plugin/agent requests) against the provider's remote channel list and
//! the local ledger, then performs ensure/join/archive. It is the ONLY
//! component allowed to mutate the directory.
//!
//! Rules (§5.2, §5.4):
//! - ensure_channel is idempotent by name; `name_taken` → adopt.
//! - Tombstoned spec_keys are NEVER recreated.
//! - Removed specs → archive (never delete); ledger keeps the row.
//! - An empty ledger rebuilds itself from the provider's list (§12).

use crate::ledger::ChannelLedger;
use t3rnel_channels::directory::{ChannelDirectory, ChannelRef, ChannelSpec, RemoteChannel};
use t3rnel_types::config::{ChannelVisibility, DesiredChannel};
use tracing::{debug, info, warn};

/// What the reconciler did (or would do, in dry-run).
#[derive(Debug, Clone)]
pub struct ReconcileAction {
    pub spec_key: String,
    pub name: String,
    /// "created" | "adopted" | "joined" | "archived" | "tombstoned_skip" |
    /// "unchanged" | "error"
    pub action: String,
    pub remote_id: Option<String>,
    pub detail: Option<String>,
}

pub struct Reconciler<'a> {
    pub provider_name: &'a str,
    pub directory: &'a dyn ChannelDirectory,
    pub ledger: &'a ChannelLedger,
    /// When true, compute actions without calling mutating methods.
    pub dry_run: bool,
}

impl<'a> Reconciler<'a> {
    /// Run one reconcile pass. `desired` is the merged desired state
    /// (operator config ∪ plugin/agent requests already namespace-checked).
    pub async fn reconcile(&self, desired: &[DesiredChannel]) -> Vec<ReconcileAction> {
        let mut actions = Vec::new();

        // Tombstoned spec keys are never recreated (§5.4).
        let desired_keys: std::collections::HashSet<String> = desired
            .iter()
            .map(spec_key_of)
            .collect();

        // 1. Ensure/join every desired channel.
        for d in desired {
            let spec_key = spec_key_of(d);
            if self
                .ledger
                .is_tombstoned(self.provider_name, &spec_key)
                .unwrap_or(false)
            {
                actions.push(ReconcileAction {
                    spec_key: spec_key.clone(),
                    name: d.name.clone(),
                    action: "tombstoned_skip".into(),
                    remote_id: None,
                    detail: Some("operator tombstoned — not recreating".into()),
                });
                continue;
            }
            match self.ensure_one(d).await {
                Ok((action, ch_ref)) => {
                    if !self.dry_run {
                        if let Err(e) = self.ledger.upsert(
                            self.provider_name,
                            &spec_key,
                            &ch_ref.id,
                            &ch_ref.name,
                            &d.kind,
                            visibility_str(d.visibility),
                            "reconciler",
                            ch_ref.adopted,
                        ) {
                            warn!(spec=%spec_key, error=%e, "ledger upsert failed");
                        }
                    }
                    actions.push(ReconcileAction {
                        spec_key: spec_key.clone(),
                        name: d.name.clone(),
                        action,
                        remote_id: Some(ch_ref.id),
                        detail: None,
                    });
                }
                Err(e) => {
                    warn!(spec=%spec_key, error=%e, "reconcile ensure failed");
                    actions.push(ReconcileAction {
                        spec_key: spec_key.clone(),
                        name: d.name.clone(),
                        action: "error".into(),
                        remote_id: None,
                        detail: Some(e),
                    });
                }
            }
        }

        // 2. Archive ledger entries whose spec_key left the desired state
        //    (unless tombstoned — already handled — or still present remotely
        //    under a different spec, which the ledger remote_id lookup catches).
        if let Ok(entries) = self.ledger.list(Some(self.provider_name)) {
            for e in entries {
                if e.tombstone || desired_keys.contains(&e.spec_key) {
                    continue;
                }
                if e.archived {
                    continue;
                }
                // Only archive if the remote channel still exists.
                if let Ok(remote) = self.directory.list_channels().await {
                    if let Some(rc) = remote.iter().find(|c| c.id == e.remote_id) {
                        if self.dry_run {
                            actions.push(ReconcileAction {
                                spec_key: e.spec_key.clone(),
                                name: e.remote_name.clone(),
                                action: "would_archive".into(),
                                remote_id: Some(e.remote_id.clone()),
                                detail: None,
                            });
                        } else {
                            let ch_ref = ChannelRef {
                                id: rc.id.clone(),
                                name: rc.name.clone(),
                                adopted: false,
                            };
                            match self.directory.archive(&ch_ref).await {
                                Ok(()) => {
                                    let _ = self.ledger.mark_archived(
                                        self.provider_name,
                                        &e.spec_key,
                                    );
                                    info!(spec=%e.spec_key, "archived removed channel");
                                    actions.push(ReconcileAction {
                                        spec_key: e.spec_key.clone(),
                                        name: e.remote_name.clone(),
                                        action: "archived".into(),
                                        remote_id: Some(e.remote_id.clone()),
                                        detail: None,
                                    });
                                }
                                Err(err) => {
                                    warn!(spec=%e.spec_key, error=%err, "archive failed");
                                    actions.push(ReconcileAction {
                                        spec_key: e.spec_key.clone(),
                                        name: e.remote_name.clone(),
                                        action: "error".into(),
                                        remote_id: Some(e.remote_id.clone()),
                                        detail: Some(format!("archive: {err}")),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        actions
    }

    async fn ensure_one(
        &self,
        d: &DesiredChannel,
    ) -> Result<(String, ChannelRef), String> {
        let spec = ChannelSpec {
            spec_key: spec_key_of(d),
            name: d.name.clone(),
            kind: d.kind.clone(),
            private: d.visibility == ChannelVisibility::Private,
            topic: if d.purpose.is_empty() {
                None
            } else {
                Some(d.purpose.clone())
            },
            namespace: d.namespace.clone(),
        };

        if self.dry_run {
            // Dry-run: report what ensure_channel would do by listing.
            let remote = self.directory.list_channels().await?;
            let exists = remote.iter().any(|c: &RemoteChannel| {
                c.name == d.name && !c.is_archived
            });
            return Ok((
                if exists { "unchanged" } else { "would_create" }.into(),
                ChannelRef {
                    id: remote
                        .iter()
                        .find(|c| c.name == d.name)
                        .map(|c| c.id.clone())
                        .unwrap_or_default(),
                    name: d.name.clone(),
                    adopted: exists,
                },
            ));
        }

        let ch = self.directory.ensure_channel(&spec).await?;
        let action = if ch.adopted { "adopted" } else { "created" }.to_string();

        // Join when configured and not already a member.
        if d.auto_join {
            if let Err(e) = self.directory.join(&ch).await {
                warn!(channel=%ch.name, error=%e, "join failed (non-fatal)");
            }
        }
        // Topic when provided.
        if let Some(topic) = &spec.topic {
            if let Err(e) = self.directory.set_topic(&ch, topic).await {
                debug!(channel=%ch.name, error=%e, "set_topic failed (non-fatal)");
            }
        }
        // Humans listed in `members` are invited so private channels are
        // never bot-only (§5.7 rule 2).
        if !d.members.is_empty() {
            if let Err(e) = self.directory.invite(&ch, &d.members).await {
                warn!(channel=%ch.name, error=%e, "member invite failed (non-fatal)");
            }
        }
        Ok((action, ch))
    }
}

/// Effective spec key: explicit field wins, else the channel name.
fn spec_key_of(d: &DesiredChannel) -> String {
    d.spec_key.clone().unwrap_or_else(|| d.name.clone())
}

fn visibility_str(v: ChannelVisibility) -> &'static str {
    match v {
        ChannelVisibility::Public => "public",
        ChannelVisibility::Private => "private",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;
    use t3rnel_channels::directory::{HistoryEntry, MemberRef};

    /// In-memory directory fake for reconcile tests.
    struct FakeDirectory {
        channels: Mutex<Vec<RemoteChannel>>,
        created: Mutex<Vec<String>>,
        archived: Mutex<Vec<String>>,
    }

    impl FakeDirectory {
        fn new() -> Self {
            Self {
                channels: Mutex::new(vec![]),
                created: Mutex::new(vec![]),
                archived: Mutex::new(vec![]),
            }
        }
    }

    #[async_trait]
    impl ChannelDirectory for FakeDirectory {
        async fn list_channels(&self) -> Result<Vec<RemoteChannel>, String> {
            Ok(self.channels.lock().unwrap().clone())
        }
        async fn ensure_channel(&self, spec: &ChannelSpec) -> Result<ChannelRef, String> {
            let mut chs = self.channels.lock().unwrap();
            if let Some(c) = chs.iter().find(|c| c.name == spec.name && !c.is_archived) {
                return Ok(ChannelRef {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    adopted: true,
                });
            }
            let id = format!("C{}", chs.len() + 1);
            chs.push(RemoteChannel {
                id: id.clone(),
                name: spec.name.clone(),
                kind: spec.kind.clone(),
                is_private: spec.private,
                is_member: true,
                is_archived: false,
            });
            self.created.lock().unwrap().push(spec.name.clone());
            Ok(ChannelRef {
                id,
                name: spec.name.clone(),
                adopted: false,
            })
        }
        async fn join(&self, _ch: &ChannelRef) -> Result<(), String> {
            Ok(())
        }
        async fn archive(&self, ch: &ChannelRef) -> Result<(), String> {
            self.archived.lock().unwrap().push(ch.id.clone());
            let mut chs = self.channels.lock().unwrap();
            if let Some(c) = chs.iter_mut().find(|c| c.id == ch.id) {
                c.is_archived = true;
            }
            Ok(())
        }
        async fn rename(&self, _ch: &ChannelRef, _n: &str) -> Result<(), String> {
            Ok(())
        }
        async fn set_topic(&self, _ch: &ChannelRef, _t: &str) -> Result<(), String> {
            Ok(())
        }
        async fn history(&self, _ch: &ChannelRef, _l: u32) -> Result<Vec<HistoryEntry>, String> {
            Ok(vec![])
        }
        async fn members(&self, _ch: &ChannelRef) -> Result<Vec<MemberRef>, String> {
            Ok(vec![])
        }
    }

    fn desired(key: &str, name: &str) -> DesiredChannel {
        DesiredChannel {
            spec_key: Some(key.into()),
            name: name.into(),
            kind: "channel".into(),
            visibility: ChannelVisibility::Public,
            purpose: String::new(),
            auto_join: true,
            namespace: None,
            members: vec![],
        }
    }

    #[tokio::test]
    async fn creates_then_adopts() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = ChannelLedger::open(&dir.path().join("c.db")).unwrap();
        let fake = FakeDirectory::new();
        let rec = Reconciler {
            provider_name: "slack",
            directory: &fake,
            ledger: &ledger,
            dry_run: false,
        };
        let d = vec![desired("system.alerts", "sys-alerts")];
        let actions = rec.reconcile(&d).await;
        assert_eq!(actions[0].action, "created");
        // Second pass adopts.
        let actions = rec.reconcile(&d).await;
        assert_eq!(actions[0].action, "adopted");
        assert_eq!(fake.created.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn tombstone_blocks_recreate() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = ChannelLedger::open(&dir.path().join("c.db")).unwrap();
        ledger
            .upsert("slack", "agent.gone", "C9", "agent-gone", "channel", "public", "agent", true)
            .unwrap();
        ledger.tombstone("slack", "agent.gone").unwrap();
        let fake = FakeDirectory::new();
        let rec = Reconciler {
            provider_name: "slack",
            directory: &fake,
            ledger: &ledger,
            dry_run: false,
        };
        let actions = rec.reconcile(&[desired("agent.gone", "agent-gone")]).await;
        assert_eq!(actions[0].action, "tombstoned_skip");
        assert!(fake.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn removed_spec_archives() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = ChannelLedger::open(&dir.path().join("c.db")).unwrap();
        let fake = FakeDirectory::new();
        // Seed: create then remove from desired.
        {
            let rec = Reconciler {
                provider_name: "slack",
                directory: &fake,
                ledger: &ledger,
                dry_run: false,
            };
            rec.reconcile(&[desired("temp.chan", "temp-chan")]).await;
        }
        let rec = Reconciler {
            provider_name: "slack",
            directory: &fake,
            ledger: &ledger,
            dry_run: false,
        };
        let actions = rec.reconcile(&[]).await;
        assert!(actions.iter().any(|a| a.action == "archived"));
        assert_eq!(fake.archived.lock().unwrap().len(), 1);
    }
}

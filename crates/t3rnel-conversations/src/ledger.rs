//! Channel ledger (§5.3): the local table remembering which remote channel
//! ids belong to which stable spec keys. It is a CACHE, not the truth —
//! on an empty ledger the reconciler rebuilds it from the provider's own
//! channel list (§12 portability).
//!
//! `spec_key` is stable across renames ("system.alerts", "agent.orchestrator");
//! `name` is only the current display name.

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub provider: String,
    pub spec_key: String,
    pub remote_id: String,
    pub remote_name: String,
    pub kind: String,
    pub visibility: String,
    pub created_by: String,
    pub adopted: bool,
    pub archived: bool,
    /// Operator deliberately removed this — reconciler must NOT recreate.
    pub tombstone: bool,
    pub last_seen_at: DateTime<Utc>,
    pub history_backfilled: bool,
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS channel_ledger (
    provider TEXT NOT NULL,
    spec_key TEXT NOT NULL,
    remote_id TEXT NOT NULL,
    remote_name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'channel',
    visibility TEXT NOT NULL DEFAULT 'public',
    created_by TEXT NOT NULL DEFAULT 'operator',
    adopted INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    tombstone INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT NOT NULL,
    history_backfilled INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, spec_key)
);
CREATE INDEX IF NOT EXISTS idx_channel_ledger_remote ON channel_ledger(provider, remote_id);
";

pub struct ChannelLedger {
    conn: Mutex<Connection>,
}

impl ChannelLedger {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Record or update a channel's ledger row. `spec_key` identifies the
    /// desired-state entry; remote fields come from the provider.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert(
        &self,
        provider: &str,
        spec_key: &str,
        remote_id: &str,
        remote_name: &str,
        kind: &str,
        visibility: &str,
        created_by: &str,
        adopted: bool,
    ) -> rusqlite::Result<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO channel_ledger
             (provider, spec_key, remote_id, remote_name, kind, visibility,
              created_by, adopted, archived, tombstone, last_seen_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,0,0,?9)
             ON CONFLICT(provider, spec_key) DO UPDATE SET
               remote_id=excluded.remote_id,
               remote_name=excluded.remote_name,
               kind=excluded.kind,
               visibility=excluded.visibility,
               adopted=excluded.adopted,
               archived=0,
               last_seen_at=excluded.last_seen_at",
            params![
                provider, spec_key, remote_id, remote_name, kind, visibility,
                created_by, adopted as i64, now
            ],
        )?;
        Ok(())
    }

    pub fn get(&self, provider: &str, spec_key: &str) -> rusqlite::Result<Option<LedgerEntry>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT provider, spec_key, remote_id, remote_name, kind, visibility,
                    created_by, adopted, archived, tombstone, last_seen_at,
                    history_backfilled
             FROM channel_ledger WHERE provider=?1 AND spec_key=?2",
            params![provider, spec_key],
            row_to_entry,
        )
        .optional()
    }

    pub fn list(&self, provider: Option<&str>) -> rusqlite::Result<Vec<LedgerEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        match provider {
            Some(p) => {
                let mut stmt = conn.prepare(
                    "SELECT provider, spec_key, remote_id, remote_name, kind, visibility,
                            created_by, adopted, archived, tombstone, last_seen_at,
                            history_backfilled
                     FROM channel_ledger WHERE provider=?1 ORDER BY spec_key",
                )?;
                let rows = stmt.query_map(params![p], row_to_entry)?;
                for r in rows {
                    out.push(r?);
                }
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT provider, spec_key, remote_id, remote_name, kind, visibility,
                            created_by, adopted, archived, tombstone, last_seen_at,
                            history_backfilled
                     FROM channel_ledger ORDER BY provider, spec_key",
                )?;
                let rows = stmt.query_map([], row_to_entry)?;
                for r in rows {
                    out.push(r?);
                }
            }
        }
        Ok(out)
    }

    /// Mark archived (spec removed from manifest) — NOT a delete (§5.4).
    pub fn mark_archived(&self, provider: &str, spec_key: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE channel_ledger SET archived=1, last_seen_at=?3
             WHERE provider=?1 AND spec_key=?2",
            params![provider, spec_key, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Tombstone: operator deliberately removed this channel — the
    /// reconciler must never recreate it (§5.4).
    pub fn tombstone(&self, provider: &str, spec_key: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE channel_ledger SET tombstone=1, archived=1, last_seen_at=?3
             WHERE provider=?1 AND spec_key=?2",
            params![provider, spec_key, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn is_tombstoned(&self, provider: &str, spec_key: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().unwrap();
        let v: Option<i64> = conn
            .query_row(
                "SELECT tombstone FROM channel_ledger WHERE provider=?1 AND spec_key=?2",
                params![provider, spec_key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.unwrap_or(0) != 0)
    }

    /// Look up a ledger entry by remote channel id (used when reconciling
    /// provider-side lists back to spec keys).
    pub fn find_by_remote(
        &self,
        provider: &str,
        remote_id: &str,
    ) -> rusqlite::Result<Option<LedgerEntry>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT provider, spec_key, remote_id, remote_name, kind, visibility,
                    created_by, adopted, archived, tombstone, last_seen_at,
                    history_backfilled
             FROM channel_ledger WHERE provider=?1 AND remote_id=?2",
            params![provider, remote_id],
            row_to_entry,
        )
        .optional()
    }
}

fn row_to_entry(r: &rusqlite::Row) -> rusqlite::Result<LedgerEntry> {
    let ts: String = r.get(10)?;
    Ok(LedgerEntry {
        provider: r.get(0)?,
        spec_key: r.get(1)?,
        remote_id: r.get(2)?,
        remote_name: r.get(3)?,
        kind: r.get(4)?,
        visibility: r.get(5)?,
        created_by: r.get(6)?,
        adopted: r.get::<_, i64>(7)? != 0,
        archived: r.get::<_, i64>(8)? != 0,
        tombstone: r.get::<_, i64>(9)? != 0,
        last_seen_at: DateTime::parse_from_rfc3339(&ts)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        history_backfilled: r.get::<_, i64>(11)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_and_tombstone() {
        let dir = tempfile::tempdir().unwrap();
        let led = ChannelLedger::open(&dir.path().join("c.db")).unwrap();
        led.upsert("slack", "system.alerts", "C123", "sys-alerts", "channel", "private", "operator", true)
            .unwrap();
        let e = led.get("slack", "system.alerts").unwrap().unwrap();
        assert_eq!(e.remote_id, "C123");
        assert!(!e.tombstone);
        led.tombstone("slack", "system.alerts").unwrap();
        assert!(led.is_tombstoned("slack", "system.alerts").unwrap());
        let by_remote = led.find_by_remote("slack", "C123").unwrap().unwrap();
        assert_eq!(by_remote.spec_key, "system.alerts");
    }

    #[test]
    fn rename_keeps_row() {
        let dir = tempfile::tempdir().unwrap();
        let led = ChannelLedger::open(&dir.path().join("c.db")).unwrap();
        led.upsert("slack", "agent.coder", "C1", "agent-coder", "channel", "public", "agent", true)
            .unwrap();
        // Rename: same spec_key, new remote name.
        led.upsert("slack", "agent.coder", "C1", "agent-coder-v2", "channel", "public", "agent", false)
            .unwrap();
        let e = led.get("slack", "agent.coder").unwrap().unwrap();
        assert_eq!(e.remote_name, "agent-coder-v2");
        assert!(!e.adopted);
    }
}

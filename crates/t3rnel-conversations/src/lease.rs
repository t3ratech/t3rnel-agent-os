//! Single-active instance lease (comms spec §12.3).
//!
//! Two daemons attached to the same chat workspace would both receive and
//! answer events — double-resolving approvals, double-posting replies. The
//! lease is one row in `conversations.db` (`active_instance`): a daemon
//! takes it before connecting channel adapters and refreshes `heartbeat_at`
//! every [`HEARTBEAT`] interval. A foreign heartbeat younger than
//! [`LEASE_TTL`] refuses the attach; an older one is treated as dead and
//! taken over. Process death stops the heartbeat, so the row expires on
//! its own — no cleanup needed on the crash path.

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// A heartbeat older than this means the holder is gone.
pub const LEASE_TTL: Duration = Duration::from_secs(90);
/// How often the holder refreshes `heartbeat_at`.
pub const HEARTBEAT: Duration = Duration::from_secs(30);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS active_instance (
    slot INTEGER PRIMARY KEY CHECK (slot = 0),
    instance_id TEXT NOT NULL,
    host TEXT NOT NULL,
    heartbeat_at INTEGER NOT NULL
);
";

/// Handle on the single `active_instance` row for one daemon process.
pub struct InstanceLease {
    conn: Mutex<Connection>,
    instance_id: String,
    host: String,
}

/// Who currently holds the lease, for diagnostics.
#[derive(Debug, Clone)]
pub struct LeaseHolder {
    pub instance_id: String,
    pub host: String,
    pub heartbeat_at: i64,
}

impl InstanceLease {
    /// Open (creating the table) and bind to `instance_id`/`host`.
    /// Does NOT acquire — call [`InstanceLease::try_acquire`].
    pub fn open(db_path: &Path, instance_id: String, host: String) -> rusqlite::Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
            instance_id,
            host,
        })
    }

    /// The current holder regardless of freshness.
    pub fn holder(&self) -> rusqlite::Result<Option<LeaseHolder>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT instance_id, host, heartbeat_at FROM active_instance WHERE slot = 0",
            [],
            |r| {
                Ok(LeaseHolder {
                    instance_id: r.get(0)?,
                    host: r.get(1)?,
                    heartbeat_at: r.get(2)?,
                })
            },
        )
        .optional()
    }

    /// Take the lease. `Ok(())` when the row is free, stale, or already
    /// ours; `Err(holder)` when a different instance heartbeated within
    /// [`LEASE_TTL`] — the caller must NOT connect channel adapters.
    pub fn try_acquire(&self) -> Result<(), LeaseHolder> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let existing = conn
            .query_row(
                "SELECT instance_id, host, heartbeat_at FROM active_instance WHERE slot = 0",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .unwrap_or(None);
        if let Some((id, host, hb)) = &existing {
            let fresh = now - hb < LEASE_TTL.as_secs() as i64;
            if fresh && id != &self.instance_id {
                return Err(LeaseHolder {
                    instance_id: id.clone(),
                    host: host.clone(),
                    heartbeat_at: *hb,
                });
            }
        }
        conn.execute(
            "INSERT INTO active_instance (slot, instance_id, host, heartbeat_at)
             VALUES (0, ?1, ?2, ?3)
             ON CONFLICT(slot) DO UPDATE SET
                 instance_id = excluded.instance_id,
                 host = excluded.host,
                 heartbeat_at = excluded.heartbeat_at",
            params![self.instance_id, self.host, now],
        )
        .expect("lease upsert");
        Ok(())
    }

    /// Refresh `heartbeat_at` — called by the heartbeat task. Only writes
    /// while we still hold the row; a stolen lease is not resurrected.
    pub fn heartbeat(&self) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE active_instance SET heartbeat_at = ?1
             WHERE slot = 0 AND instance_id = ?2",
            params![now_unix(), self.instance_id],
        );
    }

    /// Drop the row if we hold it (graceful drain).
    pub fn release(&self) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "DELETE FROM active_instance WHERE slot = 0 AND instance_id = ?1",
            params![self.instance_id],
        );
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(dir: &tempfile::TempDir, id: &str) -> InstanceLease {
        InstanceLease::open(
            &dir.path().join("conversations.db"),
            id.to_string(),
            "test-host".to_string(),
        )
        .unwrap()
    }

    #[test]
    fn first_acquire_wins_and_heartbeat_refreshes() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        assert!(a.try_acquire().is_ok());
        a.heartbeat();
        assert_eq!(a.holder().unwrap().unwrap().instance_id, "inst-a");
    }

    #[test]
    fn foreign_fresh_heartbeat_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        a.try_acquire().unwrap();
        let b = lease(&dir, "inst-b");
        let err = b.try_acquire().unwrap_err();
        assert_eq!(err.instance_id, "inst-a");
        assert_eq!(err.host, "test-host");
    }

    /// Regression: a restarted daemon started inside the old one's 90-second
    /// window, was refused the lease, never attached Slack and never retried,
    /// so approval buttons did nothing. A graceful stop now releases the row.
    #[test]
    fn a_released_lease_lets_the_next_daemon_attach_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        a.try_acquire().unwrap();
        let b = lease(&dir, "inst-b");
        assert!(b.try_acquire().is_err(), "while a holds it, b is refused");
        a.release();
        assert!(b.try_acquire().is_ok(), "once a lets go, b attaches without waiting out the TTL");
    }

    #[test]
    fn same_instance_reacquires() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        a.try_acquire().unwrap();
        assert!(a.try_acquire().is_ok());
    }

    #[test]
    fn stale_heartbeat_is_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        a.try_acquire().unwrap();
        // Age the row past the TTL.
        {
            let conn = a.conn.lock().unwrap();
            conn.execute(
                "UPDATE active_instance SET heartbeat_at = ?1 WHERE slot = 0",
                params![now_unix() - LEASE_TTL.as_secs() as i64 - 1],
            )
            .unwrap();
        }
        let b = lease(&dir, "inst-b");
        assert!(b.try_acquire().is_ok());
        assert_eq!(b.holder().unwrap().unwrap().instance_id, "inst-b");
    }

    #[test]
    fn release_frees_the_lease() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        a.try_acquire().unwrap();
        a.release();
        assert!(a.holder().unwrap().is_none());
        let b = lease(&dir, "inst-b");
        assert!(b.try_acquire().is_ok());
    }

    #[test]
    fn heartbeat_does_not_resurrect_a_stolen_lease() {
        let dir = tempfile::tempdir().unwrap();
        let a = lease(&dir, "inst-a");
        a.try_acquire().unwrap();
        // Force stale, let b take over.
        {
            let conn = a.conn.lock().unwrap();
            conn.execute(
                "UPDATE active_instance SET heartbeat_at = ?1 WHERE slot = 0",
                params![now_unix() - LEASE_TTL.as_secs() as i64 - 1],
            )
            .unwrap();
        }
        let b = lease(&dir, "inst-b");
        b.try_acquire().unwrap();
        a.heartbeat(); // must NOT overwrite b's row
        assert_eq!(b.holder().unwrap().unwrap().instance_id, "inst-b");
    }
}

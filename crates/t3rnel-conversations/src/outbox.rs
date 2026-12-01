//! Durable outbox (§4.5): every delivery is written before the provider is
//! called, so a crash never loses a message and `envelope_id` dedupes
//! retries. `chat.postMessage` has no idempotency key — the outbox row is
//! the record of truth for "did we send this".

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Pending,
    InFlight,
    Sent,
    Failed,
    Dead,
}

impl OutboxState {
    #[allow(dead_code)]
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::Sent => "sent",
            Self::Failed => "failed",
            Self::Dead => "dead",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "in_flight" => Self::InFlight,
            "sent" => Self::Sent,
            "failed" => Self::Failed,
            "dead" => Self::Dead,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OutboxEntry {
    pub envelope_id: Uuid,
    pub dest: String,
    /// Rendered message text (already scrubbed + escaped).
    pub payload: String,
    /// Route name that produced this delivery (audit).
    pub route: String,
    pub state: OutboxState,
    pub attempts: u32,
    pub next_try_at: DateTime<Utc>,
    pub remote_ts: Option<String>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS convo_outbox (
    envelope_id TEXT NOT NULL,
    dest TEXT NOT NULL,
    payload TEXT NOT NULL,
    route TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_try_at TEXT NOT NULL,
    remote_ts TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (envelope_id, dest)
);
CREATE INDEX IF NOT EXISTS idx_convo_outbox_state ON convo_outbox(state, next_try_at);
";

/// SQLite-backed outbox. One connection behind a Mutex — deliveries are
/// low-frequency (alerts/digests), so a single writer is fine.
pub struct Outbox {
    conn: Mutex<Connection>,
}

impl Outbox {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Enqueue a delivery. Idempotent on (envelope_id, dest): a duplicate
    /// emit does not create a second row (§4.5 dedupe).
    pub fn enqueue(
        &self,
        envelope_id: Uuid,
        dest: &str,
        payload: &str,
        route: &str,
    ) -> rusqlite::Result<bool> {
        let now = Utc::now();
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "INSERT OR IGNORE INTO convo_outbox
             (envelope_id, dest, payload, route, state, attempts, next_try_at, created_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', 0, ?5, ?5)",
            params![
                envelope_id.to_string(),
                dest,
                payload,
                route,
                now.to_rfc3339()
            ],
        )?;
        Ok(n > 0)
    }

    /// Entries ready to (re)try: pending/failed whose next_try_at has passed.
    pub fn due(&self, limit: usize, now: DateTime<Utc>) -> rusqlite::Result<Vec<OutboxEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT envelope_id, dest, payload, route, state, attempts, next_try_at,
                    remote_ts, last_error, created_at
             FROM convo_outbox
             WHERE state IN ('pending','failed') AND next_try_at <= ?1
             ORDER BY next_try_at ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now.to_rfc3339(), limit as i64], |r| {
            Ok(OutboxEntry {
                envelope_id: Uuid::parse_str(&r.get::<_, String>(0)?).unwrap_or_default(),
                dest: r.get(1)?,
                payload: r.get(2)?,
                route: r.get(3)?,
                state: OutboxState::parse(&r.get::<_, String>(4)?),
                attempts: r.get::<_, i64>(5)? as u32,
                next_try_at: parse_ts(&r.get::<_, String>(6)?),
                remote_ts: r.get(7)?,
                last_error: r.get(8)?,
                created_at: parse_ts(&r.get::<_, String>(9)?),
            })
        })?;
        rows.collect()
    }

    pub fn mark_sent(&self, envelope_id: Uuid, dest: &str, remote_ts: Option<&str>) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE convo_outbox SET state='sent', remote_ts=?3, last_error=NULL
             WHERE envelope_id=?1 AND dest=?2",
            params![envelope_id.to_string(), dest, remote_ts],
        )?;
        Ok(())
    }

    /// Record a failed attempt; schedules the next retry with exponential
    /// backoff (base 30s, cap 30min) or an explicit `retry_after` from the
    /// provider (429 Retry-After wins, §4.5).
    pub fn mark_failed(
        &self,
        envelope_id: Uuid,
        dest: &str,
        error: &str,
        retry_after_secs: Option<u64>,
        max_attempts: u32,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT attempts, state FROM convo_outbox WHERE envelope_id=?1 AND dest=?2",
                params![envelope_id.to_string(), dest],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((attempts, _)) = row else { return Ok(()) };
        let attempts = attempts as u32 + 1;
        let dead = attempts >= max_attempts;
        let delay_secs = retry_after_secs.unwrap_or_else(|| {
            // exponential backoff: 30s * 2^(attempts-1), capped at 30min
            (30u64 << attempts.saturating_sub(1).min(6)).min(1800)
        });
        let next = Utc::now() + chrono::Duration::seconds(delay_secs as i64);
        conn.execute(
            "UPDATE convo_outbox SET state=?3, attempts=?4, next_try_at=?5, last_error=?6
             WHERE envelope_id=?1 AND dest=?2",
            params![
                envelope_id.to_string(),
                dest,
                if dead { "dead" } else { "failed" },
                attempts as i64,
                next.to_rfc3339(),
                error
            ],
        )?;
        Ok(())
    }

    /// Count entries by state (dashboard/status surface).
    pub fn counts(&self) -> rusqlite::Result<Vec<(String, i64)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT state, COUNT(*) FROM convo_outbox GROUP BY state")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }
}

fn parse_ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enqueue_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&dir.path().join("o.db")).unwrap();
        let id = Uuid::new_v4();
        assert!(ob.enqueue(id, "slack:#a", "hi", "r1").unwrap());
        assert!(!ob.enqueue(id, "slack:#a", "hi", "r1").unwrap());
        assert_eq!(ob.counts().unwrap().len(), 1);
    }

    #[test]
    fn due_and_retry_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&dir.path().join("o.db")).unwrap();
        let id = Uuid::new_v4();
        ob.enqueue(id, "slack:#a", "hi", "r1").unwrap();
        assert_eq!(ob.due(10, Utc::now()).unwrap().len(), 1);
        ob.mark_failed(id, "slack:#a", "boom", Some(120), 5).unwrap();
        // Not due for 120s.
        assert!(ob.due(10, Utc::now()).unwrap().is_empty());
        let later = Utc::now() + chrono::Duration::seconds(121);
        assert_eq!(ob.due(10, later).unwrap().len(), 1);
    }

    #[test]
    fn dead_after_max_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&dir.path().join("o.db")).unwrap();
        let id = Uuid::new_v4();
        ob.enqueue(id, "slack:#a", "hi", "r1").unwrap();
        for _ in 0..5 {
            ob.mark_failed(id, "slack:#a", "boom", Some(0), 3).unwrap();
        }
        let counts = ob.counts().unwrap();
        assert!(counts.iter().any(|(s, n)| s == "dead" && *n >= 1));
    }
}

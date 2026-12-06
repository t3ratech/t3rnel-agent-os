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
CREATE TABLE IF NOT EXISTS convo_digest_buffer (
    envelope_id TEXT NOT NULL,
    dest TEXT NOT NULL,
    route TEXT NOT NULL,
    window_secs INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    PRIMARY KEY (envelope_id, dest)
);
";

/// SQLite-backed outbox. One connection behind a Mutex — deliveries are
/// low-frequency (alerts/digests), so a single writer is fine.
pub struct Outbox {
    conn: Mutex<Connection>,
}

/// One buffered digest envelope: (dest, route, window_secs, started_at, json).
pub type DigestRow = (String, String, u64, DateTime<Utc>, String);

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

    /// Entries ready to (re)try: pending/failed whose `next_try_at` has passed.
    ///
    /// At most `per_dest` rows per destination, oldest first, then at most
    /// `limit` overall. The per-destination cap is what keeps one destination's
    /// backlog from filling the whole batch: with a plain global oldest-first
    /// limit, tens of thousands of stale alert retries sat ahead of every other
    /// destination's rows and a digest queued behind them was never attempted.
    pub fn due(
        &self,
        per_dest: usize,
        limit: usize,
        now: DateTime<Utc>,
    ) -> rusqlite::Result<Vec<OutboxEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT envelope_id, dest, payload, route, state, attempts, next_try_at,
                    remote_ts, last_error, created_at
             FROM (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY dest ORDER BY next_try_at ASC) AS rn
                FROM convo_outbox
                WHERE state IN ('pending','failed') AND next_try_at <= ?1
             )
             WHERE rn <= ?2
             ORDER BY next_try_at ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![now.to_rfc3339(), per_dest as i64, limit as i64], |r| {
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

    /// Push an entry's next try into the future without counting an attempt.
    /// Used when the local rate limiter holds a send back: nothing was tried,
    /// so the entry neither burns one of its delivery attempts nor stays at the
    /// head of the queue.
    pub fn defer(&self, envelope_id: Uuid, dest: &str, delay_secs: u64) -> rusqlite::Result<()> {
        let next = Utc::now() + chrono::Duration::seconds(delay_secs.max(1) as i64);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE convo_outbox SET next_try_at=?3 WHERE envelope_id=?1 AND dest=?2",
            params![envelope_id.to_string(), dest, next.to_rfc3339()],
        )?;
        Ok(())
    }

    /// Retire entries still unsent after `cutoff`. An alert hours old is no
    /// longer an alert, and an unbounded backlog hides the live rows behind it.
    /// Returns the number retired.
    pub fn expire_unsent_before(&self, cutoff: DateTime<Utc>) -> rusqlite::Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE convo_outbox SET state='dead', last_error='expired: unsent past retention'
             WHERE state IN ('pending','failed') AND created_at < ?1",
            params![cutoff.to_rfc3339()],
        )
    }

    /// Persist one envelope buffered for a digest, so a restart does not lose
    /// the window's contents.
    pub fn digest_add(
        &self,
        envelope_id: Uuid,
        dest: &str,
        route: &str,
        window_secs: u64,
        started_at: DateTime<Utc>,
        envelope_json: &str,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO convo_digest_buffer
             (envelope_id, dest, route, window_secs, started_at, envelope_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                envelope_id.to_string(),
                dest,
                route,
                window_secs as i64,
                started_at.to_rfc3339(),
                envelope_json
            ],
        )?;
        Ok(())
    }

    /// Every buffered digest envelope: (dest, route, window_secs, started_at, json).
    pub fn digest_load(&self) -> rusqlite::Result<Vec<DigestRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT dest, route, window_secs, started_at, envelope_json
             FROM convo_digest_buffer ORDER BY started_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                parse_ts(&r.get::<_, String>(3)?),
                r.get::<_, String>(4)?,
            ))
        })?;
        rows.collect()
    }

    /// Drop a destination's buffered envelopes after its digest was queued.
    pub fn digest_clear(&self, dest: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM convo_digest_buffer WHERE dest=?1", params![dest])?;
        Ok(())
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
        assert_eq!(ob.due(10, 10, Utc::now()).unwrap().len(), 1);
        ob.mark_failed(id, "slack:#a", "boom", Some(120), 5).unwrap();
        // Not due for 120s.
        assert!(ob.due(10, 10, Utc::now()).unwrap().is_empty());
        let later = Utc::now() + chrono::Duration::seconds(121);
        assert_eq!(ob.due(10, 10, later).unwrap().len(), 1);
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

    #[test]
    fn one_destinations_backlog_does_not_starve_another() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&dir.path().join("o.db")).unwrap();
        for _ in 0..50 {
            ob.enqueue(Uuid::new_v4(), "slack:#flood", "x", "r").unwrap();
        }
        let digest = Uuid::new_v4();
        ob.enqueue(digest, "whatsapp:operator", "digest", "r").unwrap();
        // 51 due rows, batch limit 10: a global oldest-first LIMIT 10 would be
        // all flood rows. Fair selection must include the other destination.
        let batch = ob.due(5, 10, Utc::now() + chrono::Duration::seconds(1)).unwrap();
        assert!(batch.iter().any(|e| e.dest == "whatsapp:operator"), "digest starved by flood");
        assert_eq!(batch.iter().filter(|e| e.dest == "slack:#flood").count(), 5);
    }

    #[test]
    fn defer_moves_next_try_without_counting_an_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&dir.path().join("o.db")).unwrap();
        let id = Uuid::new_v4();
        ob.enqueue(id, "slack:#a", "hi", "r").unwrap();
        ob.defer(id, "slack:#a", 60).unwrap();
        let now = Utc::now() + chrono::Duration::seconds(1);
        assert!(ob.due(10, 10, now).unwrap().is_empty());
        let later = Utc::now() + chrono::Duration::seconds(62);
        let due = ob.due(10, 10, later).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].attempts, 0, "a deferral is not an attempt");
        assert_eq!(due[0].state, OutboxState::Pending);
    }

    #[test]
    fn expire_retires_old_unsent_rows_and_keeps_sent_and_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&dir.path().join("o.db")).unwrap();
        let (old_unsent, sent, fresh) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        ob.enqueue(old_unsent, "slack:#a", "1", "r").unwrap();
        ob.enqueue(sent, "slack:#a", "2", "r").unwrap();
        ob.mark_sent(sent, "slack:#a", Some("1.0")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let cutoff = Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        ob.enqueue(fresh, "slack:#a", "3", "r").unwrap();
        assert_eq!(ob.expire_unsent_before(cutoff).unwrap(), 1);
        let counts: std::collections::HashMap<_, _> = ob.counts().unwrap().into_iter().collect();
        assert_eq!(counts.get("dead"), Some(&1));
        assert_eq!(counts.get("sent"), Some(&1));
        assert_eq!(counts.get("pending"), Some(&1));
    }

    #[test]
    fn digest_buffer_survives_reopen_and_clears_per_destination() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let t0 = Utc::now();
        {
            let ob = Outbox::open(&path).unwrap();
            ob.digest_add(Uuid::new_v4(), "whatsapp:operator", "r", 7200, t0, "{\"a\":1}").unwrap();
            ob.digest_add(Uuid::new_v4(), "slack:#x", "r2", 600, t0, "{\"a\":2}").unwrap();
        }
        let ob = Outbox::open(&path).unwrap();
        assert_eq!(ob.digest_load().unwrap().len(), 2);
        ob.digest_clear("whatsapp:operator").unwrap();
        let left = ob.digest_load().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0, "slack:#x");
    }
}

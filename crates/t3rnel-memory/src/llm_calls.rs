//! Record of every AI call attempt: who asked, which key and model answered, and how it went.
//!
//! One row is one attempt, so a request that was refused twice and then answered leaves three rows
//! under one `request_id`. Prompts, replies, key values and provider error texts are never stored.
//!
//! Recording must not slow or fail a call: callers put rows on a bounded queue and one thread writes
//! them. When the queue is full the row is dropped and counted.

use chrono::{DateTime, Duration as Days, SecondsFormat, Utc};
use rusqlite::{params, Connection, Row};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use t3rnel_types::error::{T3rnelError, T3rnelResult};
use tracing::warn;

const QUEUE_CAPACITY: usize = 4096;
const WRITE_BATCH: usize = 256;
/// Single rows are kept this long, then summed by day.
const KEEP_DAYS: i64 = 90;
const ROLL_UP_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// Most rows one query returns.
pub const MAX_ROWS: u32 = 1000;

/// What kind of program asked for the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerKind {
    Agent,
    Plugin,
    Service,
}

impl CallerKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Plugin => "plugin",
            Self::Service => "service",
        }
    }
}

/// Who asked for the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub kind: CallerKind,
    pub id: String,
}

impl Caller {
    pub fn new(kind: CallerKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
        }
    }
}

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallStatus {
    Ok,
    RateLimited,
    RejectedKey,
    InvalidRequest,
    Overloaded,
    Timeout,
    Error,
    /// Not sent, because the provider was known to be unavailable or over its limit.
    Skipped,
}

impl CallStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::RateLimited => "rate_limited",
            Self::RejectedKey => "rejected_key",
            Self::InvalidRequest => "invalid_request",
            Self::Overloaded => "overloaded",
            Self::Timeout => "timeout",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }
}

/// One attempt, ready to be written. `None` means unknown, never zero.
#[derive(Debug, Clone)]
pub struct CallAttempt {
    pub request_id: String,
    /// 1 for the first attempt of a request.
    pub attempt: u32,
    pub ts: DateTime<Utc>,
    pub caller: Caller,
    pub provider: String,
    /// Name of the key, never its value.
    pub key_name: Option<String>,
    /// The model the caller asked for.
    pub requested_model: String,
    /// The model this attempt was sent to.
    pub model: String,
    /// The model the provider says answered.
    pub served_model: Option<String>,
    pub status: CallStatus,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub latency_ms: Option<u64>,
    /// A fixed word for the cause. Never the provider's text, which can quote the prompt.
    pub error_class: Option<&'static str>,
}

type Pricing = Box<dyn Fn(&str, u64, u64) -> Option<f64> + Send + Sync>;

enum Message {
    Attempt(Box<CallAttempt>),
    Flush(SyncSender<()>),
}

#[derive(Default)]
struct Shared {
    dropped: AtomicU64,
    pricing: OnceLock<Pricing>,
}

/// Hands attempts to the writer thread. Cheap to clone; never blocks.
#[derive(Clone)]
pub struct CallRecorder {
    queue: SyncSender<Message>,
    shared: Arc<Shared>,
}

impl CallRecorder {
    fn new(capacity: usize) -> (Self, Receiver<Message>) {
        let (queue, rows) = sync_channel(capacity);
        let shared = Arc::new(Shared::default());
        (Self { queue, shared }, rows)
    }

    /// Queue an attempt. Drops and counts it when the queue is full.
    pub fn record(&self, attempt: CallAttempt) {
        let message = Message::Attempt(Box::new(attempt));
        if self.queue.try_send(message).is_err() {
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Attempts lost since start, because the queue was full or a write failed.
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Set how cost is worked out: `(model, input tokens, output tokens)` to USD, `None` when the
    /// price is unknown. Runs on the writer thread. Only the first call has an effect.
    pub fn set_pricing(
        &self,
        pricing: impl Fn(&str, u64, u64) -> Option<f64> + Send + Sync + 'static,
    ) {
        let _ = self.shared.pricing.set(Box::new(pricing));
    }

    /// Wait until everything queued so far is written. Returns false on timeout.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (done, written) = sync_channel(1);
        let mut message = Message::Flush(done);
        loop {
            match self.queue.try_send(message) {
                Ok(()) => break,
                Err(TrySendError::Full(back)) if Instant::now() < deadline => {
                    message = back;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return false,
            }
        }
        written
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }
}

/// A stored attempt.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredCall {
    pub id: String,
    pub request_id: String,
    pub attempt: u32,
    pub ts: String,
    pub caller_kind: String,
    pub caller_id: String,
    pub provider: String,
    pub key_name: Option<String>,
    pub requested_model: String,
    pub model: String,
    pub served_model: Option<String>,
    pub kind: String,
    pub status: String,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
    pub latency_ms: Option<u64>,
    pub error_class: Option<String>,
}

/// Which stored attempts to return. An unset field matches everything.
#[derive(Debug, Clone, Default)]
pub struct CallFilter {
    pub request_id: Option<String>,
    pub caller_id: Option<String>,
    pub provider: Option<String>,
    pub key_name: Option<String>,
    pub model: Option<String>,
    pub status: Option<String>,
}

/// A column that usage can be grouped by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageGroup {
    Caller,
    Provider,
    Key,
    RequestedModel,
    Model,
}

impl std::str::FromStr for UsageGroup {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        match name {
            "caller" => Ok(Self::Caller),
            "provider" => Ok(Self::Provider),
            "key" => Ok(Self::Key),
            "requested_model" => Ok(Self::RequestedModel),
            "model" => Ok(Self::Model),
            other => Err(format!(
                "cannot group by '{other}': use caller, provider, key, requested_model or model"
            )),
        }
    }
}

/// Sums for one group. Columns that were not grouped by are `None`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CallUsage {
    pub caller_kind: Option<String>,
    pub caller_id: Option<String>,
    pub provider: Option<String>,
    pub key_name: Option<String>,
    pub requested_model: Option<String>,
    pub model: Option<String>,
    pub attempts: u64,
    pub ok: u64,
    pub rate_limited: u64,
    pub rejected_key: u64,
    pub skipped: u64,
    /// Every other way to fail.
    pub failed: u64,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
}

/// The call record: a writer thread and the queries over what it wrote.
pub struct LlmCallStore {
    conn: Arc<Mutex<Connection>>,
    recorder: CallRecorder,
}

impl LlmCallStore {
    /// Start the writer thread. It ends when the store and every recorder are gone.
    pub fn start(conn: Arc<Mutex<Connection>>) -> Self {
        let (recorder, rows) = CallRecorder::new(QUEUE_CAPACITY);
        let writer = Writer {
            conn: Arc::clone(&conn),
            shared: Arc::clone(&recorder.shared),
        };
        if let Err(e) = std::thread::Builder::new()
            .name("llm-call-writer".to_string())
            .spawn(move || writer.run(rows))
        {
            warn!(error = %e, "AI calls will not be recorded: the writer did not start");
        }
        Self { conn, recorder }
    }

    pub fn recorder(&self) -> &CallRecorder {
        &self.recorder
    }

    /// Newest attempts first.
    pub fn recent(&self, filter: &CallFilter, limit: u32) -> T3rnelResult<Vec<StoredCall>> {
        let conn = lock(&self.conn)?;
        let mut statement = conn
            .prepare(
                "SELECT id, request_id, attempt, ts, caller_kind, caller_id, provider, key_name,
                        requested_model, model, served_model, kind, status, input_tokens,
                        output_tokens, cost_usd, latency_ms, error_class
                 FROM llm_calls
                 WHERE (?1 IS NULL OR request_id = ?1)
                   AND (?2 IS NULL OR caller_id = ?2)
                   AND (?3 IS NULL OR provider = ?3)
                   AND (?4 IS NULL OR key_name = ?4)
                   AND (?5 IS NULL OR model = ?5)
                   AND (?6 IS NULL OR status = ?6)
                 ORDER BY ts DESC, attempt DESC
                 LIMIT ?7",
            )
            .map_err(memory_error)?;
        let rows = statement
            .query_map(
                params![
                    filter.request_id,
                    filter.caller_id,
                    filter.provider,
                    filter.key_name,
                    filter.model,
                    filter.status,
                    limit.min(MAX_ROWS),
                ],
                |row| {
                    Ok(StoredCall {
                        id: row.get(0)?,
                        request_id: row.get(1)?,
                        attempt: row.get(2)?,
                        ts: row.get(3)?,
                        caller_kind: row.get(4)?,
                        caller_id: row.get(5)?,
                        provider: row.get(6)?,
                        key_name: row.get(7)?,
                        requested_model: row.get(8)?,
                        model: row.get(9)?,
                        served_model: row.get(10)?,
                        kind: row.get(11)?,
                        status: row.get(12)?,
                        input_tokens: number(row, 13)?,
                        output_tokens: number(row, 14)?,
                        cost_usd: row.get(15)?,
                        latency_ms: number(row, 16)?,
                        error_class: row.get(17)?,
                    })
                },
            )
            .map_err(memory_error)?;
        rows.collect::<Result<_, _>>().map_err(memory_error)
    }

    /// Sums since a moment, largest token use first. Days that were already summed count whole.
    pub fn usage(
        &self,
        since: DateTime<Utc>,
        groups: &[UsageGroup],
    ) -> T3rnelResult<Vec<CallUsage>> {
        let column = |group: UsageGroup, name: &'static str| {
            if groups.contains(&group) {
                name
            } else {
                "NULL"
            }
        };
        // Only the fixed names above reach the SQL text.
        let sql = format!(
            "WITH calls AS (
                SELECT caller_kind, caller_id, provider, key_name, requested_model, model, status,
                       1 AS n, input_tokens, output_tokens, cost_usd
                FROM llm_calls WHERE ts >= ?1
                UNION ALL
                SELECT caller_kind, caller_id, provider, NULLIF(key_name, ''), requested_model,
                       model, status, calls, input_tokens, output_tokens, cost_usd
                FROM llm_call_days WHERE day >= substr(?1, 1, 10)
             )
             SELECT {caller_kind} AS g1, {caller_id} AS g2, {provider} AS g3, {key} AS g4,
                    {requested} AS g5, {model} AS g6,
                    SUM(n),
                    SUM(CASE WHEN status = 'ok' THEN n ELSE 0 END),
                    SUM(CASE WHEN status = 'rate_limited' THEN n ELSE 0 END),
                    SUM(CASE WHEN status = 'rejected_key' THEN n ELSE 0 END),
                    SUM(CASE WHEN status = 'skipped' THEN n ELSE 0 END),
                    SUM(CASE WHEN status IN ('ok', 'rate_limited', 'rejected_key', 'skipped')
                        THEN 0 ELSE n END),
                    SUM(input_tokens), SUM(output_tokens), SUM(cost_usd)
             FROM calls
             GROUP BY g1, g2, g3, g4, g5, g6
             ORDER BY COALESCE(SUM(input_tokens), 0) + COALESCE(SUM(output_tokens), 0) DESC,
                      SUM(n) DESC",
            caller_kind = column(UsageGroup::Caller, "caller_kind"),
            caller_id = column(UsageGroup::Caller, "caller_id"),
            provider = column(UsageGroup::Provider, "provider"),
            key = column(UsageGroup::Key, "key_name"),
            requested = column(UsageGroup::RequestedModel, "requested_model"),
            model = column(UsageGroup::Model, "model"),
        );
        let conn = lock(&self.conn)?;
        let mut statement = conn.prepare(&sql).map_err(memory_error)?;
        let rows = statement
            .query_map([timestamp(since)], |row| {
                Ok(CallUsage {
                    caller_kind: row.get(0)?,
                    caller_id: row.get(1)?,
                    provider: row.get(2)?,
                    key_name: row.get(3)?,
                    requested_model: row.get(4)?,
                    model: row.get(5)?,
                    attempts: number(row, 6)?.unwrap_or(0),
                    ok: number(row, 7)?.unwrap_or(0),
                    rate_limited: number(row, 8)?.unwrap_or(0),
                    rejected_key: number(row, 9)?.unwrap_or(0),
                    skipped: number(row, 10)?.unwrap_or(0),
                    failed: number(row, 11)?.unwrap_or(0),
                    input_tokens: number(row, 12)?,
                    output_tokens: number(row, 13)?,
                    cost_usd: row.get(14)?,
                })
            })
            .map_err(memory_error)?;
        rows.collect::<Result<_, _>>().map_err(memory_error)
    }
}

struct Writer {
    conn: Arc<Mutex<Connection>>,
    shared: Arc<Shared>,
}

impl Writer {
    fn run(self, rows: Receiver<Message>) {
        let mut next_roll_up = Instant::now();
        loop {
            if Instant::now() >= next_roll_up {
                if let Err(e) = roll_up(&self.conn, Utc::now()) {
                    warn!(error = %e, "Could not sum old AI calls by day");
                }
                next_roll_up = Instant::now() + ROLL_UP_EVERY;
            }
            let wait = next_roll_up.saturating_duration_since(Instant::now());
            let first = match rows.recv_timeout(wait) {
                Ok(message) => message,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let mut batch = Vec::new();
            let mut waiting = Vec::new();
            for message in std::iter::once(first).chain(rows.try_iter().take(WRITE_BATCH)) {
                match message {
                    Message::Attempt(attempt) => batch.push(*attempt),
                    Message::Flush(done) => waiting.push(done),
                }
            }
            if let Err(e) = self.write(&batch) {
                self.shared
                    .dropped
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                warn!(error = %e, lost = batch.len(), "Could not record AI calls");
            }
            for done in waiting {
                let _ = done.try_send(());
            }
        }
    }

    fn write(&self, batch: &[CallAttempt]) -> T3rnelResult<()> {
        if batch.is_empty() {
            return Ok(());
        }
        // Priced before the database is locked: pricing takes a lock of its own.
        let costs: Vec<Option<f64>> = batch.iter().map(|attempt| self.cost(attempt)).collect();
        let conn = lock(&self.conn)?;
        let transaction = conn.unchecked_transaction().map_err(memory_error)?;
        {
            let mut insert = transaction
                .prepare_cached(
                    "INSERT INTO llm_calls (id, request_id, attempt, ts, caller_kind, caller_id,
                        provider, key_name, requested_model, model, served_model, kind, status,
                        input_tokens, output_tokens, cost_usd, latency_ms, error_class)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'chat', ?12, ?13, ?14,
                        ?15, ?16, ?17)",
                )
                .map_err(memory_error)?;
            for (attempt, cost) in batch.iter().zip(costs) {
                insert
                    .execute(params![
                        uuid::Uuid::new_v4().to_string(),
                        attempt.request_id,
                        attempt.attempt,
                        timestamp(attempt.ts),
                        attempt.caller.kind.as_str(),
                        attempt.caller.id,
                        attempt.provider,
                        attempt.key_name,
                        attempt.requested_model,
                        attempt.model,
                        attempt.served_model,
                        attempt.status.as_str(),
                        attempt.input_tokens.map(|n| n as i64),
                        attempt.output_tokens.map(|n| n as i64),
                        cost,
                        attempt.latency_ms.map(|n| n as i64),
                        attempt.error_class,
                    ])
                    .map_err(memory_error)?;
            }
        }
        transaction.commit().map_err(memory_error)
    }

    fn cost(&self, attempt: &CallAttempt) -> Option<f64> {
        let pricing = self.shared.pricing.get()?;
        pricing(
            &attempt.model,
            attempt.input_tokens?,
            attempt.output_tokens?,
        )
    }
}

/// Sum whole days older than [`KEEP_DAYS`] and remove their single rows.
fn roll_up(conn: &Mutex<Connection>, now: DateTime<Utc>) -> T3rnelResult<usize> {
    let first_kept_day = (now - Days::days(KEEP_DAYS)).format("%Y-%m-%d").to_string();
    let conn = lock(conn)?;
    let transaction = conn.unchecked_transaction().map_err(memory_error)?;
    transaction
        .execute(
            "INSERT INTO llm_call_days (day, caller_kind, caller_id, provider, key_name,
                requested_model, model, kind, status, calls, input_tokens, output_tokens, cost_usd)
             SELECT substr(ts, 1, 10), caller_kind, caller_id, provider, COALESCE(key_name, ''),
                requested_model, model, kind, status, COUNT(*), SUM(input_tokens),
                SUM(output_tokens), SUM(cost_usd)
             FROM llm_calls WHERE ts < ?1
             GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9
             ON CONFLICT DO UPDATE SET
                calls = calls + excluded.calls,
                input_tokens = COALESCE(input_tokens + excluded.input_tokens,
                                        input_tokens, excluded.input_tokens),
                output_tokens = COALESCE(output_tokens + excluded.output_tokens,
                                         output_tokens, excluded.output_tokens),
                cost_usd = COALESCE(cost_usd + excluded.cost_usd, cost_usd, excluded.cost_usd)",
            [&first_kept_day],
        )
        .map_err(memory_error)?;
    let removed = transaction
        .execute("DELETE FROM llm_calls WHERE ts < ?1", [&first_kept_day])
        .map_err(memory_error)?;
    transaction.commit().map_err(memory_error)?;
    Ok(removed)
}

/// One fixed width, so that text order is time order.
pub(crate) fn timestamp(moment: DateTime<Utc>) -> String {
    moment.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn number(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<u64>> {
    Ok(row.get::<_, Option<i64>>(column)?.map(|n| n as u64))
}

pub(crate) fn lock(conn: &Mutex<Connection>) -> T3rnelResult<MutexGuard<'_, Connection>> {
    conn.lock()
        .map_err(|e| T3rnelError::Internal(e.to_string()))
}

pub(crate) fn memory_error(e: rusqlite::Error) -> T3rnelError {
    T3rnelError::Memory(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::run_migrations;

    const WAIT: Duration = Duration::from_secs(10);

    fn store() -> LlmCallStore {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();
        LlmCallStore::start(Arc::new(Mutex::new(conn)))
    }

    fn attempt(request_id: &str, number: u32, status: CallStatus) -> CallAttempt {
        CallAttempt {
            request_id: request_id.to_string(),
            attempt: number,
            ts: Utc::now(),
            caller: Caller::new(CallerKind::Agent, "demo"),
            provider: "acme".to_string(),
            key_name: Some("ACME_API_KEY".to_string()),
            requested_model: "big".to_string(),
            model: "big".to_string(),
            served_model: None,
            status,
            input_tokens: None,
            output_tokens: None,
            latency_ms: Some(12),
            error_class: None,
        }
    }

    fn save(store: &LlmCallStore, call: CallAttempt) {
        store.recorder().record(call);
        assert!(store.recorder().flush(WAIT));
    }

    #[test]
    fn unknown_numbers_stay_unknown() {
        let store = store();
        save(&store, attempt("r1", 1, CallStatus::RateLimited));

        let calls = store.recent(&CallFilter::default(), 10).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].status, "rate_limited");
        assert_eq!(calls[0].kind, "chat");
        assert_eq!(calls[0].input_tokens, None);
        assert_eq!(calls[0].cost_usd, None);

        let usage = store
            .usage(Utc::now() - Days::hours(1), &[UsageGroup::Key])
            .unwrap();
        assert_eq!(usage[0].key_name.as_deref(), Some("ACME_API_KEY"));
        assert_eq!(usage[0].caller_id, None, "not grouped by caller");
        assert_eq!(usage[0].rate_limited, 1);
        assert_eq!(usage[0].input_tokens, None);
    }

    #[test]
    fn a_full_queue_drops_and_counts_without_blocking() {
        // No writer, so nothing leaves the queue.
        let (recorder, _rows) = CallRecorder::new(2);
        for number in 1..=5 {
            recorder.record(attempt("r1", number, CallStatus::Ok));
        }
        assert_eq!(recorder.dropped(), 3);
        assert!(!recorder.flush(Duration::from_millis(20)));
    }

    #[test]
    fn a_failed_write_is_counted_and_the_writer_goes_on() {
        let store = store();
        let run = |sql: &str| store.conn.lock().unwrap().execute_batch(sql).unwrap();

        run("ALTER TABLE llm_calls RENAME TO away");
        save(&store, attempt("lost", 1, CallStatus::Ok));
        assert_eq!(store.recorder().dropped(), 1);

        run("ALTER TABLE away RENAME TO llm_calls");
        save(&store, attempt("kept", 1, CallStatus::Ok));
        let calls = store.recent(&CallFilter::default(), 10).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].request_id, "kept");
    }

    #[test]
    fn cost_comes_from_the_price_list_and_is_unknown_without_a_price() {
        let store = store();
        store
            .recorder()
            .set_pricing(|model, input, output| match model {
                "big" => Some((input + output) as f64),
                "free" => Some(0.0),
                _ => None,
            });
        let cost = |model: &str| {
            let mut call = attempt(model, 1, CallStatus::Ok);
            call.model = model.to_string();
            call.input_tokens = Some(2);
            call.output_tokens = Some(3);
            save(&store, call);
            let filter = CallFilter {
                model: Some(model.to_string()),
                ..Default::default()
            };
            store.recent(&filter, 1).unwrap()[0].cost_usd
        };
        assert_eq!(cost("big"), Some(5.0));
        assert_eq!(cost("free"), Some(0.0));
        assert_eq!(cost("unlisted"), None);
    }

    #[test]
    fn filters_and_the_row_limit_apply() {
        let store = store();
        for number in 1..=3 {
            save(&store, attempt("a", number, CallStatus::RateLimited));
        }
        save(&store, attempt("b", 1, CallStatus::Ok));

        let refused = CallFilter {
            status: Some("rate_limited".to_string()),
            ..Default::default()
        };
        assert_eq!(store.recent(&refused, 10).unwrap().len(), 3);
        assert_eq!(store.recent(&refused, 2).unwrap().len(), 2);
        let nobody = CallFilter {
            caller_id: Some("x' OR '1'='1".to_string()),
            ..Default::default()
        };
        assert!(store.recent(&nobody, 10).unwrap().is_empty());
    }

    #[test]
    fn old_days_are_summed_once_and_still_counted() {
        let store = store();
        let old = Utc::now() - Days::days(KEEP_DAYS + 5);
        let save_old = |tokens: Option<u64>| {
            let mut call = attempt("old", 1, CallStatus::Ok);
            call.ts = old;
            call.key_name = None;
            call.input_tokens = tokens;
            save(&store, call);
        };
        save_old(Some(10));
        save_old(None);
        save(&store, attempt("new", 1, CallStatus::Ok));
        assert_eq!(roll_up(&store.conn, Utc::now()).unwrap(), 2);

        // A late row for a day that was already summed is added to it.
        save_old(Some(7));
        assert_eq!(roll_up(&store.conn, Utc::now()).unwrap(), 1);
        assert_eq!(roll_up(&store.conn, Utc::now()).unwrap(), 0);

        let left = store.recent(&CallFilter::default(), 10).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].request_id, "new");

        let all = store.usage(old, &[]).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!((all[0].attempts, all[0].ok), (4, 4));
        assert_eq!(all[0].input_tokens, Some(17));
        assert_eq!(all[0].output_tokens, None);

        let by_key = store.usage(old, &[UsageGroup::Key]).unwrap();
        assert!(by_key.iter().any(|usage| usage.key_name.is_none()));

        let recent = store.usage(Utc::now() - Days::days(1), &[]).unwrap();
        assert_eq!(recent[0].attempts, 1);
    }

    #[test]
    fn no_calls_means_no_groups() {
        let since = Utc::now() - Days::days(1);
        assert!(store().usage(since, &[]).unwrap().is_empty());
        assert!("prompt".parse::<UsageGroup>().is_err());
    }
}

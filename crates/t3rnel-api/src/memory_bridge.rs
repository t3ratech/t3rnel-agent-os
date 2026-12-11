//! Memory → comms bridge: every remembered record revision becomes one
//! `memory.remembered` envelope in the conversations pipeline.
//!
//! Comms routes decide where it goes (`memory.*` → the private vault channel
//! and the operator's phone in the shipped config). This replaces the
//! standalone `memory-notifications` timer program, which kept its own Slack
//! and WhatsApp delivery and its own delivery database beside comms.
//!
//! Delivery guarantees come from the pipeline (durable outbox, retries). The
//! bridge only has to hand each event over once: it reads the memory event
//! log from a persisted position, emits, then advances the position. A fresh
//! install starts at the current end of the log so history is not replayed
//! as a flood of notifications.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use t3rnel_conversations::{ConversationsService, DataClass, Envelope, Severity, Source, Trust};
use t3rnel_kernel::kernel::T3rnelKernel;
use tracing::warn;

/// Envelope kind the routes match on.
pub const KIND: &str = "memory.remembered";
const PAGE: usize = 200;
const TICK: Duration = Duration::from_secs(30);

/// Build the envelope for one memory event, or `None` when the event is not a
/// newly remembered revision (forget, expire, supersede, …).
pub fn envelope_for(event: &Value) -> Option<Envelope> {
    if event.get("op").and_then(Value::as_str) != Some("remember") {
        return None;
    }
    let record = event.pointer("/payload/record")?;
    let body = record
        .get("content")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())?;
    let id = record
        .get("id")
        .and_then(Value::as_str)
        .or_else(|| event.get("record_id").and_then(Value::as_str))
        .unwrap_or("unknown");
    let revision = record.get("revision").and_then(Value::as_i64).unwrap_or(1);

    let mut env = Envelope::new(Source::Core, KIND);
    env.title = format!("New memory: {}", record_title(record))
        .chars()
        .take(120)
        .collect();
    env.body = body.to_string();
    env.severity = Severity::Info;
    env.data_class = DataClass::Personal;
    // Memory content is written by agents and tools, so it is rendered as
    // quoted data, never as instruction.
    env.trust = Trust::Untrusted;
    env.thread_key = Some(format!("memory:{id}:{revision}"));
    Some(env)
}

/// A short human title: the summary when it is prose and short, else the key,
/// else the kind.
fn record_title(record: &Value) -> &str {
    let summary = record.get("summary").and_then(Value::as_str).unwrap_or("");
    if !summary.trim().is_empty()
        && !summary.trim_start().starts_with('{')
        && summary.chars().count() <= 160
    {
        return summary;
    }
    record
        .get("key")
        .and_then(Value::as_str)
        .or_else(|| record.get("kind").and_then(Value::as_str))
        .unwrap_or("Memory")
}

fn cursor_path(home: &Path) -> PathBuf {
    home.join("conversations").join("memory-bridge.cursor")
}

fn read_cursor(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn write_cursor(path: &Path, seq: i64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, seq.to_string())?;
    std::fs::rename(tmp, path)
}

/// One page of the memory event log after `since`, read as the operator.
async fn events_after(kernel: &Arc<T3rnelKernel>, since: i64) -> Result<Vec<Value>, String> {
    let (ctx, scope) = kernel.unified_memory_context(None)?;
    let memory = kernel.memory.clone();
    let out = tokio::task::spawn_blocking(move || {
        memory.unified_command(&ctx, &scope, "events", json!({"since": since, "limit": PAGE}))
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    out.get("events")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "memory events response has no events".to_string())
}

fn seq_of(event: &Value) -> Option<i64> {
    event.get("seq").and_then(Value::as_i64)
}

/// Bring the bridge up to date: emit every remembered revision after the
/// persisted position. Returns how many envelopes were emitted.
pub async fn run_once(
    kernel: &Arc<T3rnelKernel>,
    service: &Arc<ConversationsService>,
    cursor: &Path,
) -> Result<usize, String> {
    let mut next = match read_cursor(cursor) {
        Some(seq) => seq,
        None => {
            // First run: start at the end of the log.
            let mut high = 0;
            loop {
                let page = events_after(kernel, high).await?;
                match page.iter().filter_map(seq_of).max() {
                    Some(max) if max > high => high = max,
                    _ => break,
                }
                if page.len() < PAGE {
                    break;
                }
            }
            write_cursor(cursor, high).map_err(|e| e.to_string())?;
            return Ok(0);
        }
    };
    let mut emitted = 0;
    loop {
        let page = events_after(kernel, next).await?;
        if page.is_empty() {
            return Ok(emitted);
        }
        for event in &page {
            let seq = seq_of(event).ok_or("memory event has no sequence")?;
            if seq <= next {
                return Err(format!("memory event log went backwards at {seq}"));
            }
            if let Some(env) = envelope_for(event) {
                service.emit(env).await;
                emitted += 1;
            }
            write_cursor(cursor, seq).map_err(|e| e.to_string())?;
            next = seq;
        }
        if page.len() < PAGE {
            return Ok(emitted);
        }
    }
}

/// Run the bridge on a fixed tick for the life of the daemon.
pub fn spawn(kernel: Arc<T3rnelKernel>, service: Arc<ConversationsService>) {
    let cursor = cursor_path(&kernel.config.home_dir);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            if let Err(error) = run_once(&kernel, &service, &cursor).await {
                warn!(%error, "memory bridge tick failed; retrying next tick");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remember(seq: i64, record: Value) -> Value {
        json!({"seq": seq, "op": "remember", "record_id": "r-1", "payload": {"record": record}})
    }

    #[test]
    fn a_remembered_revision_becomes_one_private_untrusted_envelope() {
        let env = envelope_for(&remember(
            7,
            json!({"id": "r-1", "revision": 3, "summary": "Fleet decided", "content": "full text"}),
        ))
        .expect("remember events are announced");
        assert_eq!(env.kind, KIND);
        assert_eq!(env.title, "New memory: Fleet decided");
        assert_eq!(env.body, "full text");
        assert_eq!(env.trust, Trust::Untrusted);
        assert_eq!(env.data_class, DataClass::Personal);
        assert_eq!(env.thread_key.as_deref(), Some("memory:r-1:3"));
        assert!(matches!(env.source, Source::Core));
    }

    #[test]
    fn other_operations_and_empty_records_are_not_announced() {
        let forget = json!({"seq": 1, "op": "forget", "payload": {"record": {"content": "x"}}});
        assert!(envelope_for(&forget).is_none());
        assert!(envelope_for(&remember(2, json!({"id": "r", "content": "  "}))).is_none());
        assert!(envelope_for(&json!({"seq": 3, "op": "remember", "payload": {}})).is_none());
    }

    #[test]
    fn the_title_falls_back_from_json_or_long_summaries_to_the_key() {
        let json_summary = json!({"summary": "{\"a\":1}", "key": "decision:x", "content": "c"});
        assert_eq!(record_title(&json_summary), "decision:x");
        let long = json!({"summary": "s".repeat(161), "kind": "fact", "content": "c"});
        assert_eq!(record_title(&long), "fact");
        assert_eq!(record_title(&json!({"content": "c"})), "Memory");
    }

    #[test]
    fn the_cursor_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = cursor_path(dir.path());
        assert_eq!(read_cursor(&path), None, "a fresh install has no position");
        write_cursor(&path, 42).unwrap();
        assert_eq!(read_cursor(&path), Some(42));
        write_cursor(&path, 43).unwrap();
        assert_eq!(read_cursor(&path), Some(43));
    }
}

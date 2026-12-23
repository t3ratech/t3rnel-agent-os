//! Journald collector: tails user-systemd units via `journalctl`, keeping a
//! per-unit cursor so each poll returns only new lines. Cursor state is
//! persisted to a JSON file so restarts don't replay history (first poll
//! after boot looks back `initial_lookback`).

use crate::service::RawLine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tracing::warn;

/// One journald unit to collect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournaldUnit {
    /// systemd unit name, e.g. "t3rnel-daemon.service".
    pub unit: String,
    /// Source label used in envelopes/routes, e.g. "unit:t3rnel-daemon".
    pub label: String,
    /// Lines kept per poll (newest wins) — bounds memory on a noisy unit.
    #[serde(default = "default_max_lines")]
    pub max_lines: usize,
}

fn default_max_lines() -> usize {
    500
}

#[derive(Default, Serialize, Deserialize)]
struct CursorState {
    /// unit → epoch seconds of last successful poll.
    #[serde(default)]
    cursors: HashMap<String, i64>,
}

/// Polls configured journald units for new lines.
pub struct JournaldCollector {
    units: Vec<JournaldUnit>,
    state_path: PathBuf,
    cursors: HashMap<String, i64>,
}

impl JournaldCollector {
    /// `state_path` e.g. `<home>/conversations/telemetry-cursors.json`.
    pub fn new(units: Vec<JournaldUnit>, state_path: PathBuf) -> Self {
        let cursors = Self::load_cursors(&state_path);
        Self {
            units,
            state_path,
            cursors,
        }
    }

    fn load_cursors(path: &Path) -> HashMap<String, i64> {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<CursorState>(&s).ok())
            .map(|s| s.cursors)
            .unwrap_or_default()
    }

    fn save_cursors(&self) {
        let state = CursorState { cursors: self.cursors.clone() };
        if let Ok(json) = serde_json::to_string(&state) {
            if let Some(parent) = self.state_path.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            let _ = std::fs::write(&self.state_path, json);
        }
    }

    pub fn unit_count(&self) -> usize {
        self.units.len()
    }

    /// Poll every unit once; returns all new lines across units.
    /// Blocking-ish (spawns journalctl per unit) — call via spawn_blocking
    /// or accept the ~100ms/unit cost on the telemetry tick.
    pub async fn poll(&mut self) -> Vec<RawLine> {
        let mut out = Vec::new();
        let now_epoch = Utc::now().timestamp();
        for unit in self.units.clone() {
            let since = since_arg(self.cursors.get(&unit.unit).copied());
            // Cursor taken BEFORE the read: a gap loses logs, an overlap only
            // repeats a second (same trade-off as loki_ship.py).
            match self.read_unit(&unit, &since).await {
                Ok(lines) => {
                    self.cursors.insert(unit.unit.clone(), now_epoch);
                    out.extend(lines);
                }
                Err(e) => {
                    warn!(unit=%unit.unit, error=%e, "telemetry: journalctl poll failed");
                }
            }
        }
        self.save_cursors();
        out.truncate(10_000); // hard bound per tick
        out
    }

    async fn read_unit(&self, unit: &JournaldUnit, since: &str) -> Result<Vec<RawLine>, String> {
        let output = tokio::process::Command::new("journalctl")
            .args([
                "--user-unit", &unit.unit,
                "-u", &unit.unit,
                "--since", since,
                "--no-pager",
                "-o", "cat",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
            .map_err(|e| format!("spawn: {e}"))?;
        if !output.status.success() {
            return Err(format!("journalctl exit {}", output.status));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut lines: Vec<RawLine> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| RawLine {
                source: unit.label.clone(),
                ts: Utc::now(),
                severity: classify_level(l),
                text: strip_ansi(l.trim()),
            })
            .collect();
        if lines.len() > unit.max_lines {
            lines.drain(0..lines.len() - unit.max_lines);
        }
        Ok(lines)
    }
}

/// `journalctl --since` argument for a stored cursor. The cursor is a UTC epoch,
/// and a wall-clock string would be read as *local* time: on a UTC+2 host every
/// poll re-read two hours of history and fed each old line to the alert engine
/// again, so one journal line counted once per poll. `@<epoch>` has no zone.
fn since_arg(cursor_epoch: Option<i64>) -> String {
    match cursor_epoch {
        Some(ts) => format!("@{ts}"),
        None => "10 min ago".into(),
    }
}

/// Remove ANSI escape sequences so level markers match regardless of
/// color/tracing styling. Handles CSI (`ESC [ params final-byte`) and
/// single-char escapes (`ESC <char>`); other bytes pass through.
fn strip_ansi(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b {
            i += 1;
            if i < b.len() && b[i] == b'[' {
                i += 1;
                // CSI: parameter/intermediate bytes until a final byte 0x40-0x7E.
                while i < b.len() && !(0x40..=0x7e).contains(&b[i]) {
                    i += 1;
                }
                i += 1; // consume final byte (or run off the end)
            } else if i < b.len() {
                i += 1; // two-byte escape like ESC ( B
            }
            continue;
        }
        // Copy one full UTF-8 char.
        let ch_len = utf8_len(b[i]);
        out.push_str(&s[i..(i + ch_len).min(s.len())]);
        i += ch_len;
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// The first `level=<word>` token in a line, when it names a known level.
fn stated_level(line: &str) -> Option<t3rnel_conversations::Severity> {
    use t3rnel_conversations::Severity;
    let lower = line.to_lowercase();
    let at = lower.find("level=")? + "level=".len();
    let word: String = lower[at..].chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    match word.as_str() {
        "critical" | "fatal" => Some(Severity::Critical),
        "error" => Some(Severity::Error),
        "warn" | "warning" => Some(Severity::Warn),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

/// Heuristic level classification for journal lines. Our Rust services log
/// through tracing (`INFO`/`WARN`/`ERROR` tokens); Node/python services vary.
/// Conservative: only upgrades on explicit markers, defaults to Info.
pub fn classify_level(line: &str) -> t3rnel_conversations::Severity {
    use t3rnel_conversations::Severity;
    // Strip ANSI SGR escapes first — tracing output is `\x1b[33m WARN\x1b[0m`,
    // so " WARN " never matches the raw text and warn lines mentioning
    // "error" in the message get upgraded to Error by the fallback below.
    let clean = strip_ansi(line);
    // A level the emitter states itself (`level=warn`) beats words in the
    // message body: a provider error text such as "Groq API error 429" would
    // otherwise match the " ERROR " marker below and turn a recovered failover
    // into an error. The first `level=` token wins, so a quoted message after
    // it cannot override it.
    if let Some(sev) = stated_level(&clean) {
        return sev;
    }
    let upper = clean.to_ascii_uppercase();
    // Whole-word-ish markers first.
    for (marker, sev) in [
        ("CRITICAL", Severity::Critical),
        (" FATAL ", Severity::Critical),
        ("PANIC", Severity::Critical),
        (" ERROR ", Severity::Error),
        ("ERROR:", Severity::Error),
        (" ERR ", Severity::Error),
        (" WARN ", Severity::Warn),
        ("WARNING:", Severity::Warn),
        (" WARN:", Severity::Warn),
    ] {
        if upper.contains(marker) {
            return sev;
        }
    }
    // Common structured forms: "level=error", "level\":\"error", "ERROR]".
    let lower = clean.to_lowercase();
    if lower.contains("level=error") || lower.contains("level\":\"error") || lower.contains("[error]") {
        return Severity::Error;
    }
    if lower.contains("level=warn") || lower.contains("level\":\"warn") || lower.contains("[warn]") {
        return Severity::Warn;
    }
    if lower.contains("error") || lower.contains("failed") || lower.contains("failure") {
        return Severity::Error;
    }
    if lower.contains("warn") {
        return Severity::Warn;
    }
    Severity::Info
}

#[cfg(test)]
mod tests {
    use super::*;
    use t3rnel_conversations::Severity;

    #[test]
    fn since_is_an_epoch_so_the_host_timezone_cannot_shift_it() {
        assert_eq!(since_arg(Some(1_797_411_690)), "@1797411690");
        assert_eq!(since_arg(None), "10 min ago");
    }

    #[test]
    fn a_stated_level_beats_the_word_error_in_the_message() {
        // The gateway's failed-attempt line: the router fails over, so it is a
        // warning, although the provider's message says "error".
        let attempt = "[Proxy] 08:41:16 fail 0543c7 a0 groq - openai/gpt-oss-120b lat=295ms level=warn err=\"Groq API error 429: Rate limit reached\"";
        assert_eq!(classify_level(attempt), Severity::Warn);
        // Without a stated level the same text still reads as an error.
        let bare = attempt.replace("level=warn ", "");
        assert_eq!(classify_level(&bare), Severity::Error);
        // A request that failed outright says so.
        assert_eq!(
            classify_level("[FallbackLoop] level=error request failed after 3 attempt(s): provider_error 502"),
            Severity::Error
        );
        // The first stated level wins over one quoted later in the message.
        assert_eq!(classify_level("x level=info err=\"level=error\""), Severity::Info);
        assert_eq!(classify_level("odd level=banana error happened"), Severity::Error);
    }

    #[test]
    fn ansi_wrapped_warn_stays_warn() {
        // tracing emits `\x1b[33m WARN\x1b[0m` — without stripping, " WARN "
        // never matches and the message's "error" text upgrades it to Error.
        let line = "\u{1b}[2m2026-12-02T05:57:02Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m api.prompt: circuit breaker: error, opening circuit";
        assert_eq!(classify_level(line), Severity::Warn);
    }

    #[test]
    fn ansi_wrapped_error_is_error() {
        let line = "\u{1b}[2m2026-12-02T05:57:02Z\u{1b}[0m \u{1b}[31m ERROR\u{1b}[0m api.prompt: something broke";
        assert_eq!(classify_level(line), Severity::Error);
    }

    #[test]
    fn plain_levels_still_classify() {
        assert_eq!(classify_level("2026-01-01 INFO all good"), Severity::Info);
        assert_eq!(classify_level("2026-01-01 WARN careful"), Severity::Warn);
        assert_eq!(classify_level("2026-01-01 ERROR boom"), Severity::Error);
        assert_eq!(classify_level("node: level=error request failed"), Severity::Error);
    }
}

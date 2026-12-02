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
            let since = self
                .cursors
                .get(&unit.unit)
                .map(|ts| {
                    chrono::DateTime::from_timestamp(*ts, 0)
                        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
                        .unwrap_or_else(|| "10 min ago".into())
                })
                .unwrap_or_else(|| "10 min ago".into());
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
                text: l.trim().to_string(),
            })
            .collect();
        if lines.len() > unit.max_lines {
            lines.drain(0..lines.len() - unit.max_lines);
        }
        Ok(lines)
    }
}

/// Heuristic level classification for journal lines. Our Rust services log
/// through tracing (`INFO`/`WARN`/`ERROR` tokens); Node/python services vary.
/// Conservative: only upgrades on explicit markers, defaults to Info.
pub fn classify_level(line: &str) -> t3rnel_conversations::Severity {
    use t3rnel_conversations::Severity;
    let upper = line.to_ascii_uppercase();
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
    let lower = line.to_lowercase();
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

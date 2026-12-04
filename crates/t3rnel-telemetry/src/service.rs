//! Telemetry service: owns collectors + the alert engine. Each `tick`
//! polls collectors, feeds the engine, and returns the Envelopes the caller
//! should push into `t3rnel-conversations` (the API layer does the emit —
//! this crate never holds a sender).

use crate::engine::{signature_of, source_label, AlertEngine, AlertRule, FiredAlert};
use crate::journald::{JournaldCollector, JournaldUnit};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use t3rnel_conversations::{DataClass, Envelope, Severity, Source, Trust};
use t3rnel_types::config::{TelemetryConfig, TelemetryRule as ConfigRule};
use tracing::debug;

/// One collected log line, pre-envelope.
#[derive(Debug, Clone)]
pub struct RawLine {
    /// Collector source label, e.g. "unit:t3rnel-daemon".
    pub source: String,
    pub ts: DateTime<Utc>,
    pub severity: Severity,
    pub text: String,
}

/// Collector configuration parsed from `[conversations.telemetry]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryServiceConfig {
    /// Journald units to tail.
    pub units: Vec<JournaldUnit>,
    /// Alert rules.
    pub rules: Vec<AlertRule>,
    /// Emit one `telemetry.line` envelope per warn+ line (digest-routed).
    /// Alert rules still apply on top.
    pub emit_lines: bool,
    /// Max line-envelopes per tick (flood guard).
    pub max_line_envelopes_per_tick: usize,
}

impl From<&TelemetryConfig> for TelemetryServiceConfig {
    fn from(c: &TelemetryConfig) -> Self {
        Self {
            units: c
                .units
                .iter()
                .map(|u| JournaldUnit {
                    unit: u.unit.clone(),
                    label: source_label("unit", &u.unit),
                    max_lines: u.max_lines,
                })
                .collect(),
            rules: c.rules.iter().map(config_rule_to_engine).collect(),
            emit_lines: c.emit_lines,
            max_line_envelopes_per_tick: c.max_line_envelopes_per_tick,
        }
    }
}

/// Owns collectors + engine; `tick` is the only entry point.
pub struct TelemetryService {
    collector: Option<JournaldCollector>,
    engine: AlertEngine,
    emit_lines: bool,
    max_lines_per_tick: usize,
    enabled: bool,
    /// `/ack` suppressions (§6.4) — `sig:*` keys drop fired alerts.
    silences: t3rnel_conversations::silence::SilenceStore,
}

impl TelemetryService {
    /// Build from config. `state_dir` holds the journald cursor file.
    /// Returns a disabled service when telemetry is off or has no units —
    /// ticks then cost nothing.
    pub fn new(config: &TelemetryConfig, state_dir: &std::path::Path) -> Self {
        let svc_cfg = TelemetryServiceConfig::from(config);
        let collector = if svc_cfg.units.is_empty() {
            None
        } else {
            Some(JournaldCollector::new(
                svc_cfg.units,
                state_dir.join("telemetry-cursors.json"),
            ))
        };
        Self {
            collector,
            engine: AlertEngine::new(svc_cfg.rules),
            emit_lines: svc_cfg.emit_lines,
            max_lines_per_tick: svc_cfg.max_line_envelopes_per_tick.max(1),
            enabled: config.enabled,
            silences: t3rnel_conversations::silence::SilenceStore::new(
                state_dir.join("silences.json"),
            ),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled && self.collector.is_some()
    }

    /// One collection cycle. Returns envelopes to emit, in order:
    /// line envelopes first (warn+ only when `emit_lines`), then alerts.
    pub async fn tick(&mut self) -> Vec<Envelope> {
        if !self.enabled() {
            return Vec::new();
        }
        let Some(collector) = self.collector.as_mut() else {
            return Vec::new();
        };
        let lines = collector.poll().await;
        let now = Utc::now();
        let mut out = Vec::new();
        // `/ack` silences (§6.4): acknowledged signatures don't re-alert.
        let active_silences = self.silences.active_keys(now);
        // Coalesce warn+ line envelopes by (source, signature) so a repeated
        // transport/log storm is one digest item with a count, not one per line.
        let mut line_groups: Vec<(String, Severity, usize, String)> = Vec::new();
        let mut group_index: HashMap<(String, String), usize> = HashMap::new();

        for line in &lines {
            // The conversations pipeline logs its own delivery failures. Turning
            // those into envelopes feeds the pipeline its own failures: each
            // failed delivery logs a warning, which becomes an envelope, which
            // fails to deliver. Lines the pipeline wrote about itself never
            // re-enter it.
            if is_pipeline_self_line(&line.text) {
                continue;
            }
            // Alert engine sees every line (rules choose their own floor).
            for alert in self.engine.observe(line, now) {
                if active_silences.contains(&format!("sig:{}", alert.signature)) {
                    continue;
                }
                out.push(alert_envelope(&alert));
            }
            if self.emit_lines && line.severity >= Severity::Warn {
                let sig = signature_of(&line.text);
                let key = (line.source.clone(), sig);
                match group_index.get(&key) {
                    Some(&i) => {
                        let g = &mut line_groups[i];
                        if line.severity > g.1 {
                            g.1 = line.severity;
                        }
                        g.2 += 1;
                    }
                    None => {
                        group_index.insert(key, line_groups.len());
                        line_groups.push((
                            line.source.clone(),
                            line.severity,
                            1,
                            line.text.clone(),
                        ));
                    }
                }
            }
        }
        let group_total = line_groups.len();
        for (source, severity, count, text) in line_groups.into_iter().take(self.max_lines_per_tick) {
            out.push(line_envelope(&source, severity, count, &text));
        }
        if group_total > self.max_lines_per_tick {
            debug!("telemetry: line-envelope cap hit; some warn signatures not emitted");
        }
        out
    }
}

/// True for a log line the comms pipeline or the telemetry service itself
/// wrote (their tracing targets or the `conversations:` message prefix).
pub(crate) fn is_pipeline_self_line(text: &str) -> bool {
    text.contains("t3rnel_conversations")
        || text.contains("t3rnel_telemetry")
        || text.contains(" conversations: ")
        || text.contains("telemetry: ")
}

fn line_envelope(source: &str, severity: Severity, count: usize, text: &str) -> Envelope {
    let mut env = Envelope::new(Source::Telemetry(source.to_string()), "telemetry.line");
    env.severity = severity;
    let headline = first_words(text, 8);
    env.title = if count > 1 {
        format!("{} ×{}: {}", source, count, headline)
    } else {
        format!("{}: {}", source, headline)
    };
    env.body = text.to_string();
    env.data_class = DataClass::Public;
    env.trust = Trust::CoreAuthored;
    env
}

fn alert_envelope(alert: &FiredAlert) -> Envelope {
    let mut env = Envelope::new(Source::Telemetry(alert.source_label.clone()), alert.kind.clone());
    env.severity = alert.severity;
    let window_min = alert.window.num_minutes().max(1);
    // Title shows a real sample (digits intact); the collapsed signature is
    // only a grouping key and reads as noise ("gemini-#.#-flash").
    let headline = alert
        .samples
        .first()
        .map(|s| first_words(s, 10))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| alert.signature.clone());
    env.title = format!(
        "{} ×{} in {}m: {}",
        alert.rule, alert.count, window_min, headline
    );
    let mut body = format!(
        "Rule `{}` fired: {} matching line(s) from `{}` in the last {}m.\n",
        alert.rule, alert.count, alert.source_label, window_min
    );
    for sample in &alert.samples {
        body.push_str(&format!("• {}\n", sample));
    }
    env.body = body.trim_end().to_string();
    env.data_class = DataClass::Public;
    env.trust = Trust::CoreAuthored;
    env
}

fn config_rule_to_engine(r: &ConfigRule) -> AlertRule {
    AlertRule {
        name: r.name.clone(),
        source: r.source.clone(),
        match_text: r.match_text.clone(),
        min_level: r.min_level.clone(),
        window: r.window.clone(),
        threshold: r.threshold,
        cooldown: r.cooldown.clone(),
        kind: r.kind.clone(),
        severity: r.severity.clone(),
    }
}

fn first_words(s: &str, n: usize) -> String {
    s.split_whitespace().take(n).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_self_lines_are_recognised_and_real_lines_are_not() {
        assert!(is_pipeline_self_line(
            "2026-12-03T12:56:37Z WARN t3rnel_conversations::service: conversations: delivery failed dest=slack:#a error=x"
        ));
        assert!(is_pipeline_self_line("2026-12-03T12:56:37Z DEBUG t3rnel_telemetry::service: telemetry: line-envelope cap hit"));
        assert!(!is_pipeline_self_line(
            "2026-12-03T12:56:37Z WARN t3rnel_api::server: whatsapp gateway connection closed"
        ));
        assert!(!is_pipeline_self_line("[Health] Key 3 (google) transport error: fetch failed"));
    }
}

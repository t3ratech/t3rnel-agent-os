//! Alert engine (§8.3): declarative rules `{ match, window, threshold }`
//! evaluated over collected lines. Coalescing key = rule + source +
//! signature, so a storm becomes ONE alert carrying a count, not a flood.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use t3rnel_conversations::{Severity, Source};

use crate::service::RawLine;

/// One declarative alert rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRule {
    /// Stable rule name (appears in the alert title and audit trail).
    pub name: String,
    /// Glob over the collector source label (`unit:t3rnel-daemon`, `*`).
    pub source: String,
    /// Case-insensitive substring the line must contain. Empty = any line
    /// at `min_level` or above.
    pub match_text: String,
    /// Minimum severity that can trigger ("debug"|"info"|"warn"|"error"|"critical").
    pub min_level: String,
    /// Sliding window, e.g. "10m". Hits older than this stop counting.
    pub window: String,
    /// Hits inside `window` required to fire.
    pub threshold: usize,
    /// Minimum gap between alerts for the same signature, e.g. "30m".
    pub cooldown: String,
    /// Envelope kind emitted on fire (default "telemetry.alert").
    pub kind: String,
    /// Envelope severity on fire.
    pub severity: String,
}

impl Default for AlertRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            source: "*".into(),
            match_text: String::new(),
            min_level: "warn".into(),
            window: "10m".into(),
            threshold: 3,
            cooldown: "30m".into(),
            kind: "telemetry.alert".into(),
            severity: "error".into(),
        }
    }
}

/// A fired alert, ready to become an Envelope.
#[derive(Debug, Clone)]
pub struct FiredAlert {
    pub rule: String,
    pub kind: String,
    pub severity: Severity,
    pub source_label: String,
    pub signature: String,
    pub count: usize,
    pub window: Duration,
    pub samples: Vec<String>,
}

struct RuleState {
    /// signature → hit timestamps (sliding window).
    hits: HashMap<String, VecDeque<DateTime<Utc>>>,
    /// signature → last alert time (cooldown).
    last_alert: HashMap<String, DateTime<Utc>>,
    /// signature → up to 3 recent sample lines for the alert body.
    samples: HashMap<String, Vec<String>>,
}

fn parse_duration(spec: &str, default_secs: i64) -> Duration {
    let s = spec.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1i64),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    num.parse::<i64>()
        .map(|n| Duration::seconds(n.saturating_mul(mult)))
        .unwrap_or_else(|_| Duration::seconds(default_secs))
}

/// Glob match: `*` any run, `?` single char; no glob chars = exact match.
fn glob_match(pat: &str, text: &str) -> bool {
    if !pat.contains('*') && !pat.contains('?') {
        return pat == text;
    }
    // Iterative glob with backtracking on '*'.
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti, mut star_p, mut star_t) = (0usize, 0usize, usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if star_p != usize::MAX {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Coalescing signature: normalized line (lowercase, digits collapsed) so
/// "error at 10.0.0.1" and "error at 10.0.0.2" count as the same incident.
pub(crate) fn signature_of(line: &str) -> String {
    let mut out = String::with_capacity(96);
    let mut last_digit = false;
    for c in line.chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                out.push('#');
            }
            last_digit = true;
        } else {
            last_digit = false;
            out.extend(c.to_lowercase());
        }
        if out.len() >= 96 {
            break;
        }
    }
    out
}

/// Stateful rule evaluator. One instance per service; `observe` every
/// collected line, collect [`FiredAlert`]s.
pub struct AlertEngine {
    rules: Vec<AlertRule>,
    states: Vec<RuleState>,
}

impl AlertEngine {
    pub fn new(rules: Vec<AlertRule>) -> Self {
        let states = rules.iter().map(|_| RuleState {
            hits: HashMap::new(),
            last_alert: HashMap::new(),
            samples: HashMap::new(),
        }).collect();
        Self { rules, states }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Feed one line; returns alerts that crossed their threshold now.
    pub fn observe(&mut self, line: &RawLine, now: DateTime<Utc>) -> Vec<FiredAlert> {
        let mut fired = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let state = &mut self.states[idx];
            // source glob
            if !glob_match(&rule.source, &line.source) {
                continue;
            }
            // level floor
            let min_sev = Severity::parse(&rule.min_level).unwrap_or(Severity::Warn);
            if line.severity < min_sev {
                continue;
            }
            // text match (case-insensitive substring)
            if !rule.match_text.is_empty()
                && !line.text.to_lowercase().contains(&rule.match_text.to_lowercase())
            {
                continue;
            }
            let window = parse_duration(&rule.window, 600);
            let cooldown = parse_duration(&rule.cooldown, 1800);
            let sig = if rule.match_text.is_empty() {
                signature_of(&line.text)
            } else {
                rule.match_text.to_lowercase()
            };
            let hits = state.hits.entry(sig.clone()).or_default();
            hits.push_back(now);
            {
                let samples = state.samples.entry(sig.clone()).or_default();
                samples.push(line.text.chars().take(200).collect());
                if samples.len() > 3 {
                    samples.remove(0);
                }
            }
            while let Some(&front) = hits.front() {
                if now.signed_duration_since(front) > window {
                    hits.pop_front();
                } else {
                    break;
                }
            }
            if hits.len() < rule.threshold {
                continue;
            }
            // Cooldown per signature.
            if let Some(&last) = state.last_alert.get(&sig) {
                if now.signed_duration_since(last) < cooldown {
                    continue;
                }
            }
            state.last_alert.insert(sig.clone(), now);
            fired.push(FiredAlert {
                rule: rule.name.clone(),
                kind: if rule.kind.is_empty() { "telemetry.alert".into() } else { rule.kind.clone() },
                severity: Severity::parse(&rule.severity).unwrap_or(Severity::Error),
                source_label: line.source.clone(),
                signature: sig.clone(),
                count: hits.len(),
                window,
                samples: state.samples.get(&sig).cloned().unwrap_or_default(),
            });
        }
        fired
    }
}

/// Build the source label used in routes/envelopes: `unit:<name>` etc.
pub fn source_label(kind: &str, name: &str) -> String {
    format!("{kind}:{name}")
}

/// Map a [`Source`] back to its telemetry label for route debugging.
pub fn telemetry_source(label: &str) -> Source {
    Source::Telemetry(label.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(source: &str, sev: Severity, text: &str) -> RawLine {
        RawLine {
            source: source.into(),
            ts: Utc::now(),
            severity: sev,
            text: text.into(),
        }
    }

    fn rule() -> AlertRule {
        AlertRule {
            name: "err-storm".into(),
            source: "unit:*".into(),
            match_text: String::new(),
            min_level: "error".into(),
            window: "10m".into(),
            threshold: 3,
            cooldown: "30m".into(),
            kind: "telemetry.alert".into(),
            severity: "error".into(),
        }
    }

    #[test]
    fn glob_and_threshold_coalesce() {
        let mut eng = AlertEngine::new(vec![rule()]);
        let now = Utc::now();
        // Below the error floor: never counts.
        assert!(eng.observe(&line("unit:a.service", Severity::Warn, "warn"), now).is_empty());
        // "err 1"/"err 2"/"err 3" normalize to the same signature (digits
        // collapse) → they coalesce; the third hit crosses threshold 3.
        eng.observe(&line("unit:a.service", Severity::Error, "err 1"), now);
        eng.observe(&line("unit:a.service", Severity::Error, "err 2"), now);
        let fired = eng.observe(&line("unit:a.service", Severity::Error, "err 3"), now);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].count, 3);
        // Cooldown: an immediate same-signature hit does not re-fire.
        assert!(eng.observe(&line("unit:a.service", Severity::Error, "err 4"), now).is_empty());
        // A different signature is independent.
        eng.observe(&line("unit:a.service", Severity::Error, "other failure"), now);
        eng.observe(&line("unit:a.service", Severity::Error, "other failure"), now);
        assert_eq!(
            eng.observe(&line("unit:a.service", Severity::Error, "other failure"), now).len(),
            1
        );
    }

    #[test]
    fn source_glob_and_text_match_filter() {
        let mut r = rule();
        r.source = "unit:t3rnel-daemon*".into();
        r.match_text = "quota".into();
        r.threshold = 1;
        let mut eng = AlertEngine::new(vec![r]);
        let now = Utc::now();
        assert!(eng.observe(&line("unit:other.service", Severity::Error, "quota hit"), now).is_empty());
        assert!(eng.observe(&line("unit:t3rnel-daemon.service", Severity::Error, "no match"), now).is_empty());
        assert_eq!(eng.observe(&line("unit:t3rnel-daemon.service", Severity::Error, "LLM quota hit"), now).len(), 1);
    }
}

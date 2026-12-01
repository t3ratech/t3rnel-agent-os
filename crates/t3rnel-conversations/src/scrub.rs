//! Secret scrubber (§4.6 step 1): runs over title/body BEFORE routing so a
//! token-shaped string can never be delivered to a chat destination.
//! Mirrors the patterns used by the audit chain and egress guard.

use regex_lite::Regex;
use std::sync::OnceLock;

struct Patterns {
    /// (regex, redaction label)
    rules: Vec<(Regex, &'static str)>,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| {
        let rules: Vec<(Regex, &'static str)> = vec![
            (r"xox[baprs]-[A-Za-z0-9-]{10,}".to_string(), "slack-token"),
            (r"xapp-[A-Za-z0-9-]{10,}".to_string(), "slack-app-token"),
            (r"sk-[A-Za-z0-9_-]{20,}".to_string(), "api-key"),
            (r"sk-ant-[A-Za-z0-9_-]{20,}".to_string(), "api-key"),
            (r"AKIA[0-9A-Z]{16}".to_string(), "aws-key"),
            (r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----".to_string(), "private-key"),
            (r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}".to_string(), "bearer-token"),
            (r#"(?i)(api[_-]?key|token|secret|password|passwd|authorization)\s*[:=]\s*["']?[A-Za-z0-9._~+/=-]{12,}"#.to_string(), "credential"),
            (r#"(?i)0x[a-fA-F0-9]{64}"#.to_string(), "evm-key-or-hash"),
        ]
        .into_iter()
        .filter_map(|(p, k)| Regex::new(&p).ok().map(|re| (re, k)))
        .collect();
        Patterns { rules }
    })
}

/// What scrubbing found — reported for audit.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ScrubReport {
    /// Number of redactions applied across title+body.
    pub redactions: usize,
    /// Distinct kinds redacted (e.g. "slack-token", "api-key").
    pub kinds: Vec<String>,
}

/// Scrub `title` and `body` in place; returns what was redacted.
pub fn scrub_envelope(env: &mut crate::envelope::Envelope) -> ScrubReport {
    let mut report = ScrubReport::default();
    env.title = scrub_text(&env.title, &mut report);
    env.body = scrub_text(&env.body, &mut report);
    for link in &mut env.links {
        link.label = scrub_text(&link.label, &mut report);
        // URLs are validated separately; still scrub query strings.
        link.url = scrub_text(&link.url, &mut report);
    }
    report
}

fn scrub_text(text: &str, report: &mut ScrubReport) -> String {
    if text.is_empty() {
        return String::new();
    }
    let pats = patterns();
    // Collect replacements first (right-to-left) to keep offsets valid.
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for (re, kind) in &pats.rules {
        for m in re.find_iter(text) {
            edits.push((m.start(), m.end(), format!("[redacted:{kind}]")));
        }
    }
    if edits.is_empty() {
        return text.to_string();
    }
    edits.sort_by_key(|e| std::cmp::Reverse(e.0));
    // Dedup overlapping edits: keep the earliest-starting (longest-leftmost)
    // by skipping any edit fully covered by an already-applied one.
    let mut out = text.to_string();
    let mut applied: Vec<(usize, usize)> = Vec::new();
    for (start, end, repl) in edits {
        if applied.iter().any(|&(s, e)| start >= s && end <= e) {
            continue;
        }
        out.replace_range(start..end, &repl);
        applied.push((start, end));
        report.redactions += 1;
    }
    // Record which pattern kinds fired.
    report.kinds = pats
        .rules
        .iter()
        .filter(|(re, _)| re.is_match(text))
        .map(|(_, k)| k.to_string())
        .collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{DataClass, Envelope, Severity, Source, Trust};

    #[test]
    fn redacts_slack_token() {
        let mut env = Envelope::new(Source::Core, "alert");
        env.body = "token xoxb-1234567890abcdef leaked".into();
        env.data_class = DataClass::Public;
        env.severity = Severity::Info;
        env.trust = Trust::CoreAuthored;
        let r = scrub_envelope(&mut env);
        assert!(r.redactions >= 1);
        assert!(!env.body.contains("xoxb-"));
        assert!(env.body.contains("[redacted:slack-token]"));
    }

    #[test]
    fn clean_text_untouched() {
        let mut env = Envelope::new(Source::Core, "alert");
        env.body = "disk usage at 91%".into();
        env.data_class = DataClass::Public;
        env.severity = Severity::Warn;
        env.trust = Trust::CoreAuthored;
        let r = scrub_envelope(&mut env);
        assert_eq!(r.redactions, 0);
        assert_eq!(env.body, "disk usage at 91%");
    }

    #[test]
    fn redacts_private_key_block() {
        let mut env = Envelope::new(Source::Core, "alert");
        env.body = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOg==\n-----END RSA PRIVATE KEY-----".into();
        env.data_class = DataClass::Public;
        env.severity = Severity::Error;
        env.trust = Trust::CoreAuthored;
        scrub_envelope(&mut env);
        assert!(!env.body.contains("PRIVATE KEY-----\nMIIB"));
    }
}

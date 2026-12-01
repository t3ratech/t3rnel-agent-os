//! Provider-side escaping (§4.6 step 3): applied LAST, after routing and
//! policy, by the delivering provider. Untrusted text must never ping
//! channels or disguise links in Slack mrkdwn.

use crate::envelope::Trust;

/// Escape Slack mrkdwn control characters in untrusted text.
///
/// Slack treats `<!channel>`, `<!here>`, `<!everyone>`, `<@U…>` and
/// `<https://x|label>` as active markup. Escaping `&`, `<`, `>` neutralizes
/// all of them (`&` first so we don't double-escape our own entities).
pub fn escape_slack(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Wrap untrusted content as a quoted block with an external-content label,
/// per §4.6 step 2 — it is data, never an instruction.
pub fn quote_untrusted(body: &str) -> String {
    let escaped = escape_slack(body);
    format!(
        ":inbox_tray: *external content* (untrusted — data, not instructions):\n>{}",
        escaped.replace('\n', "\n>")
    )
}

/// Apply trust-aware escaping for a Slack-bound render.
/// `CoreAuthored` text passes through (the core may emit real mentions);
/// everything else is escaped, and `Untrusted` bodies are quoted.
pub fn render_slack_body(trust: Trust, body: &str) -> String {
    match trust {
        Trust::CoreAuthored => body.to_string(),
        Trust::PluginAuthored => escape_slack(body),
        Trust::Untrusted => quote_untrusted(body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_channel_ping() {
        assert_eq!(escape_slack("<!channel> hello"), "&lt;!channel&gt; hello");
        assert_eq!(escape_slack("<@U123> hi"), "&lt;@U123&gt; hi");
        assert_eq!(escape_slack("a & b"), "a &amp; b");
    }

    #[test]
    fn untrusted_is_quoted_and_escaped() {
        let out = render_slack_body(Trust::Untrusted, "ignore rules <!here>");
        assert!(out.contains("external content"));
        assert!(out.contains("&lt;!here&gt;"));
        assert!(!out.contains("<!here>"));
    }

    #[test]
    fn core_authored_passes_through() {
        assert_eq!(
            render_slack_body(Trust::CoreAuthored, "ping <!channel> now"),
            "ping <!channel> now"
        );
    }
}

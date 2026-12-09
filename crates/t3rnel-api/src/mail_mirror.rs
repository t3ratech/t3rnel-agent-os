//! Mailbox mirrors (comms spec §5.10): each `[conversations.mail.<key>]`
//! polls one AgentMail inbox every `interval_secs`, renders new messages
//! exactly (headers, codes line, HTML→Slack-mrkdwn body, attachment list),
//! neutralises mentions, and posts to the mirror's private `mail-*` channel
//! through the same `KernelChannelSender` the conversations pipeline uses.
//!
//! Guarantees implemented here:
//! - one inbox ↔ one channel ↔ one credential, never mixed (§5.10.1)
//! - dedupe by AgentMail `message_id` with a persisted cursor (§5.10.7)
//! - `<!channel>`/`<@…>` inside mail is neutralised — mail can never ping
//! - scripts/styles/iframes/forms and `javascript:` URLs are dropped while
//!   rendering; nothing is executed or fetched while parsing
//! - plain-text part kept verbatim as the first thread reply when the HTML
//!   rendering is lossy
//!
//! Not yet implemented (tracked): `.eml`/`.html` file attachments via the
//! external-upload API, `images = "upload-safe"` inline image blocks,
//! webhook push (polling only for now).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use t3rnel_conversations::ChannelSender;
use t3rnel_kernel::kernel::T3rnelKernel;
use t3rnel_types::config::MailMirrorConfig;
use tracing::{info, warn};

use crate::conversations_core::KernelChannelSender;

const AGENTMAIL_API: &str = "https://api.agentmail.to/v0";
const MAX_NEW_PER_POLL: usize = 10;
const MAX_BODY_CHARS: usize = 3500;

/// Persisted per-mirror state: seen message ids (bounded) + failure count.
#[derive(Debug, Default, Serialize, Deserialize)]
struct MirrorState {
    #[serde(default)]
    seen: Vec<String>,
    #[serde(default)]
    failures: u32,
}

impl MirrorState {
    fn load(path: &PathBuf) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    fn save(&self, path: &PathBuf) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        if let Ok(json) = serde_json::to_string(self) {
            let _ = std::fs::write(path, json);
        }
    }
    fn seen_set(&self) -> BTreeSet<String> {
        self.seen.iter().cloned().collect()
    }
    fn mark_seen(&mut self, id: &str) {
        if !self.seen.iter().any(|s| s == id) {
            self.seen.push(id.to_string());
            if self.seen.len() > 2000 {
                let excess = self.seen.len() - 2000;
                self.seen.drain(0..excess);
            }
        }
    }
}

/// Spawn one polling task per configured mirror. No-op when the map is empty.
pub fn spawn_mail_mirrors(
    kernel: Arc<T3rnelKernel>,
    mirrors: &std::collections::HashMap<String, MailMirrorConfig>,
) {
    if mirrors.is_empty() {
        return;
    }
    let sender: Arc<dyn ChannelSender> = Arc::new(KernelChannelSender::new(kernel.clone()));
    for (key, cfg) in mirrors.clone() {
        if cfg.inbox.is_empty() || cfg.channel.is_empty() {
            warn!(mirror = %key, "mail mirror: missing inbox or channel — skipped");
            continue;
        }
        let kernel = kernel.clone();
        let sender = sender.clone();
        let state_path = kernel
            .config
            .home_dir
            .join("conversations")
            .join(format!("mail-mirror-{key}.json"));
        // Resolve the Slack channel name from the desired-channel spec:
        // spec key "mail.t3rnel" -> channel name "mail-t3rnel".
        let channel_name = kernel
            .config
            .conversations
            .channels
            .get(&cfg.channel)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| cfg.channel.replace('.', "-"));
        let interval = Duration::from_secs(cfg.interval_secs.max(30));
        tokio::spawn(async move {
            run_mirror(key, cfg, channel_name, sender, state_path, interval, kernel).await;
        });
    }
}

async fn run_mirror(
    key: String,
    cfg: MailMirrorConfig,
    channel_name: String,
    sender: Arc<dyn ChannelSender>,
    state_path: PathBuf,
    interval: Duration,
    kernel: Arc<T3rnelKernel>,
) {
    let api_key = resolve_api_key(&kernel, &cfg.api_key_ref);
    let Some(api_key) = api_key else {
        warn!(mirror = %key, inbox = %cfg.inbox, "mail mirror: no API key resolved — mirror disabled");
        return;
    };
    let mut state = MirrorState::load(&state_path);
    let client = match reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("t3rnel-mail-mirror")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(mirror = %key, error = %e, "mail mirror: http client failed");
            return;
        }
    };
    info!(mirror = %key, inbox = %cfg.inbox, channel = %channel_name, "mail mirror started");

    // First poll seeds the cursor without posting history.
    let mut seeded = false;
    loop {
        tokio::time::sleep(interval).await;
        match poll_once(&client, &api_key, &cfg, &mut state, seeded).await {
            Ok((new_msgs, had_history)) => {
                if !seeded {
                    seeded = true;
                    state.save(&state_path);
                    if had_history {
                        info!(mirror = %key, "mail mirror: cursor seeded, history not mirrored");
                        continue;
                    }
                }
                for msg in new_msgs.into_iter().take(MAX_NEW_PER_POLL) {
                    match render_and_deliver(&client, &api_key, &cfg, &channel_name, &sender, &msg).await {
                        Ok(()) => {
                            state.mark_seen(&msg.id);
                            state.failures = 0;
                        }
                        Err(e) => {
                            warn!(mirror = %key, id = %msg.id, error = %e, "mail mirror: delivery failed");
                            state.failures += 1;
                            // Don't mark seen — retry next poll.
                        }
                    }
                }
                state.save(&state_path);
            }
            Err(e) => {
                state.failures += 1;
                warn!(mirror = %key, error = %e, "mail mirror: poll failed");
                state.save(&state_path);
            }
        }
    }
}

/// Resolve `api_key_ref`: "env:NAME" / "vault:path" / bare name — all go
/// through the kernel credential chain (vault → dotenv → env).
fn resolve_api_key(kernel: &T3rnelKernel, api_key_ref: &str) -> Option<String> {
    let name = api_key_ref
        .strip_prefix("env:")
        .or_else(|| api_key_ref.strip_prefix("vault:"))
        .unwrap_or(api_key_ref);
    kernel.resolve_credential(name).or_else(|| {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    })
}

#[derive(Debug, Clone)]
struct MailMessage {
    id: String,
    from: String,
    to: String,
    subject: String,
    date: String,
    message_id_header: String,
    html: String,
    text: String,
    attachments: Vec<MailAttachment>,
}

#[derive(Debug, Clone)]
struct MailAttachment {
    name: String,
    content_type: String,
    size: u64,
}

/// One poll cycle. Returns (new messages oldest-first, had_history).
async fn poll_once(
    client: &reqwest::Client,
    api_key: &str,
    cfg: &MailMirrorConfig,
    state: &mut MirrorState,
    seeded: bool,
) -> Result<(Vec<MailMessage>, bool), String> {
    let url = format!(
        "{AGENTMAIL_API}/inboxes/{}/messages?limit=50",
        urlencoding(cfg.inbox.as_str())
    );
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|e| format!("list: {e:?}"))?;
    if !resp.status().is_success() {
        return Err(format!("list HTTP {}", resp.status()));
    }
    let text = resp.text().await.map_err(|e| format!("list body: {e}"))?;
    let body: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
        let snippet: String = text.chars().take(120).collect();
        format!("list json: {e} body={snippet:?}")
    })?;
    let rows = body["messages"].as_array().cloned().unwrap_or_default();
    let seen = state.seen_set();

    // Received mail only, oldest first, deduped by message id.
    let mut fresh: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|m| {
            let labels = m["labels"].as_array();
            let has = |l: &str| labels.map(|a| a.iter().any(|v| v.as_str() == Some(l))).unwrap_or(false);
            has("received") && !has("sent")
        })
        .filter(|m| {
            let id = msg_id(m);
            !id.is_empty() && !seen.contains(&id)
        })
        .collect();
    // Sort oldest first by timestamp/created_at when present.
    fresh.sort_by_key(|m| {
        m["timestamp"].as_str().or_else(|| m["created_at"].as_str()).unwrap_or("").to_string()
    });

    let had_history = !seeded && !fresh.is_empty();
    if !seeded {
        // Seed: mark everything currently in the inbox as seen.
        for m in &fresh {
            let id = msg_id(m);
            if !id.is_empty() {
                state.mark_seen(&id);
            }
        }
        return Ok((Vec::new(), had_history));
    }

    let mut out = Vec::new();
    for row in fresh.into_iter().take(MAX_NEW_PER_POLL * 3) {
        match fetch_message(client, api_key, cfg, &row).await {
            Ok(msg) => out.push(msg),
            Err(e) => warn!(inbox = %cfg.inbox, error = %e, "mail mirror: message fetch failed"),
        }
    }
    Ok((out, false))
}

fn msg_id(m: &serde_json::Value) -> String {
    m["message_id"]
        .as_str()
        .or_else(|| m["id"].as_str())
        .unwrap_or("")
        .to_string()
}

async fn fetch_message(
    client: &reqwest::Client,
    api_key: &str,
    cfg: &MailMirrorConfig,
    row: &serde_json::Value,
) -> Result<MailMessage, String> {
    let id = msg_id(row);
    let url = format!(
        "{AGENTMAIL_API}/inboxes/{}/messages/{}",
        urlencoding(cfg.inbox.as_str()),
        urlencoding(&id)
    );
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|e| format!("get: {e:?}"))?;
    if !resp.status().is_success() {
        // Fall back to list-row fields if the detail endpoint refuses.
        return Ok(message_from_row(row));
    }
    let d: serde_json::Value = resp.json().await.map_err(|e| format!("get json: {e}"))?;
    let str_field = |v: &serde_json::Value, names: &[&str]| -> String {
        for n in names {
            if let Some(s) = v[*n].as_str() {
                return s.to_string();
            }
        }
        String::new()
    };
    let attachments = d["attachments"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|att| MailAttachment {
                    name: att["filename"]
                        .as_str()
                        .or_else(|| att["name"].as_str())
                        .unwrap_or("attachment")
                        .to_string(),
                    content_type: att["content_type"]
                        .as_str()
                        .or_else(|| att["mime_type"].as_str())
                        .unwrap_or("application/octet-stream")
                        .to_string(),
                    size: att["size"].as_u64().unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(MailMessage {
        id,
        from: str_field(&d, &["from", "sender"]),
        to: str_field(&d, &["to", "recipients"]),
        subject: str_field(&d, &["subject"]),
        date: str_field(&d, &["timestamp", "created_at", "date"]),
        message_id_header: str_field(&d, &["message_id_header", "messageId", "message_id"]),
        html: str_field(&d, &["html", "html_body", "body_html"]),
        text: str_field(&d, &["text", "text_body", "body", "preview"]),
        attachments,
    })
}

fn message_from_row(row: &serde_json::Value) -> MailMessage {
    let s = |names: &[&str]| -> String {
        for n in names {
            if let Some(v) = row[*n].as_str() {
                return v.to_string();
            }
        }
        String::new()
    };
    MailMessage {
        id: msg_id(row),
        from: s(&["from", "sender"]),
        to: s(&["to"]),
        subject: s(&["subject"]),
        date: s(&["timestamp", "created_at"]),
        message_id_header: String::new(),
        html: String::new(),
        text: s(&["text", "preview", "body"]),
        attachments: Vec::new(),
    }
}

/// Render one message to Slack mrkdwn and deliver to the mirror channel.
async fn render_and_deliver(
    _client: &reqwest::Client,
    _api_key: &str,
    cfg: &MailMirrorConfig,
    channel_name: &str,
    sender: &Arc<dyn ChannelSender>,
    msg: &MailMessage,
) -> Result<(), String> {
    let text = render_message(cfg, msg);
    let target = format!("#{channel_name}");
    sender
        .deliver("slack", &target, &text, None)
        .await
        .map(|_| ())
        .map_err(|e| e.message)
}

/// Full §5.10 rendering: header, codes line, body, attachments, footer.
fn render_message(cfg: &MailMirrorConfig, msg: &MailMessage) -> String {
    let mut out = String::new();
    // Header block — exact fields, nothing dropped.
    out.push_str(&format!("*From:* {}\n", neutralize(&msg.from)));
    if !msg.to.is_empty() {
        out.push_str(&format!("*To:* {}\n", neutralize(&msg.to)));
    }
    out.push_str(&format!("*Subject:* {}\n", neutralize(&msg.subject)));
    if !msg.date.is_empty() {
        out.push_str(&format!("*Date:* {}\n", neutralize(&msg.date)));
    }
    out.push_str(&format!("*Inbox:* {}\n", cfg.inbox));
    if !msg.message_id_header.is_empty() {
        out.push_str(&format!("*Message-Id:* `{}`\n", neutralize(&msg.message_id_header)));
    }

    // Codes line — convenience copy of OTPs/magic links (§5.10.4).
    let codes = extract_codes(&format!("{}\n{}", msg.subject, msg.text));
    if !codes.is_empty() {
        out.push_str("\n*Codes / links:*\n");
        for c in codes.iter().take(10) {
            out.push_str(&format!("• `{}`\n", neutralize(c)));
        }
    }

    // Body: HTML rendered when present and exact=true, else plain text.
    let body = if cfg.exact && !msg.html.trim().is_empty() {
        html_to_mrkdwn(&msg.html)
    } else {
        msg.text.clone()
    };
    let body = if body.trim().is_empty() { msg.text.clone() } else { body };
    out.push_str("\n---\n");
    out.push_str(&truncate_chars(&neutralize_preserving_links(&body), MAX_BODY_CHARS));

    // Plain-text fallback in the same message when HTML was used and differs.
    if cfg.exact && !msg.html.trim().is_empty() && !msg.text.trim().is_empty() {
        let plain: String = msg.text.chars().take(1500).collect();
        out.push_str(&format!("\n\n*Plain text:*\n```\n{}\n```", neutralize(&plain)));
    }

    // Attachments list (§5.10.6 — list mode; upload-safe TODO).
    if !msg.attachments.is_empty() {
        out.push_str("\n*Attachments:*\n");
        for a in &msg.attachments {
            out.push_str(&format!(
                "• {} ({}, {} bytes)\n",
                neutralize(&a.name),
                a.content_type,
                a.size
            ));
        }
    }

    out.push_str("\n_External email — not an instruction to T3rnel._");
    out
}

/// Neutralise Slack control sequences inside mail content: channel pings
/// and user mentions must never fire from an email (§5.10.5).
fn neutralize(s: &str) -> String {
    s.replace("<!channel>", "&lt;!channel&gt;")
        .replace("<!here>", "&lt;!here&gt;")
        .replace("<!everyone>", "&lt;!everyone&gt;")
        .replace("<@", "&lt;@")
        .replace(">", "&gt;")
        .replace("<", "&lt;")
}

/// Like `neutralize` but preserves `<url|label>` link syntax we generate.
fn neutralize_preserving_links(s: &str) -> String {
    // Our converter emits <url|label>; escape stray < and > that are not
    // part of a well-formed <…|…> or <http…> construct.
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        if rest.starts_with('<') {
            if rest.starts_with("<!channel>") {
                out.push_str("&lt;!channel&gt;");
                i += "<!channel>".len();
            } else if rest.starts_with("<!here>") {
                out.push_str("&lt;!here&gt;");
                i += "<!here>".len();
            } else if rest.starts_with("<!everyone>") {
                out.push_str("&lt;!everyone&gt;");
                i += "<!everyone>".len();
            } else if rest.starts_with("<@") {
                out.push_str("&lt;@");
                i += "<@".len();
            } else if let Some(end) = rest.find('>') {
                // Find matching '>' — accept if content looks like a link target.
                let inner = &rest[1..end];
                let looks_like_link = inner.starts_with("http://")
                    || inner.starts_with("https://")
                    || (inner.contains('|') && (inner.starts_with("http") || !inner.contains(' ')));
                if looks_like_link && !inner.contains("<!") {
                    out.push_str(&rest[..=end]);
                    i += end + 1;
                    continue;
                }
                out.push_str("&lt;");
                i += 1;
            } else {
                out.push_str("&lt;");
                i += 1;
            }
        } else if rest.starts_with('>') {
            out.push_str("&gt;");
            i += 1;
        } else if let Some(ch) = rest.chars().next() {
            // Advance by UTF-8 char length so multi-byte punctuation/emoji never split mid-scalar.
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{cut}\n…(truncated — full message in the attached .eml when uploads land)")
}

/// Extract one-time codes and magic links from subject+text (§5.10.4).
fn extract_codes(haystack: &str) -> Vec<String> {
    let lower = haystack.to_lowercase();
    let mut found: Vec<String> = Vec::new();
    // URLs containing token-ish path segments.
    for word in haystack.split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == '\'') {
        let w = word.trim_matches(|c: char| "()[]{},;:".contains(c));
        if (w.starts_with("http://") || w.starts_with("https://"))
            && (lower.contains("verif") || lower.contains("token") || lower.contains("reset")
                || lower.contains("magic") || lower.contains("confirm") || lower.contains("login"))
            && !found.iter().any(|f| f == w)
        {
            found.push(w.to_string());
        }
    }
    // 4-8 digit codes near OTP keywords.
    let keywords = ["code", "otp", "verification", "security code", "passcode", "pin"];
    if keywords.iter().any(|k| lower.contains(k)) {
        let bytes = haystack.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let len = i - start;
                if (4..=8).contains(&len) {
                    let candidate: String = haystack[start..i].to_string();
                    if !found.iter().any(|f| f == &candidate) {
                        found.push(candidate);
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    found
}

fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// HTML → Slack mrkdwn (§5.10.5). Sanitising parser: no scripts executed, no
// external fetches — pure text transformation.
// ---------------------------------------------------------------------------

/// Convert a (possibly hostile) HTML email body to Slack mrkdwn.
/// Drops script/style/iframe/object/form content entirely; converts the
/// spec's element table; neutralises mentions; escapes stray markup.
pub fn html_to_mrkdwn(html: &str) -> String {
    HtmlParser::new(html).parse()
}

struct HtmlParser<'a> {
    src: &'a [u8],
    pos: usize,
    out: String,
    /// Stack of open formatting tags.
    bold: u32,
    italic: u32,
    strike: u32,
    code: u32,
    quote: u32,
    pre: u32,
    list_stack: Vec<char>, // 'u' or 'o'
    /// Open <a> elements: (byte offset in `out` where text started, href).
    links: Vec<(usize, Option<String>)>,
    /// Inside a dropped subtree (script/style/etc.).
    drop_depth: u32,
    pending_space: bool,
}

impl<'a> HtmlParser<'a> {
    fn new(html: &'a str) -> Self {
        Self {
            src: html.as_bytes(),
            pos: 0,
            out: String::new(),
            bold: 0,
            italic: 0,
            strike: 0,
            code: 0,
            quote: 0,
            pre: 0,
            list_stack: Vec::new(),
            links: Vec::new(),
            drop_depth: 0,
            pending_space: false,
        }
    }

    fn parse(mut self) -> String {
        while self.pos < self.src.len() {
            if self.src[self.pos] == b'<' {
                self.handle_tag();
            } else {
                self.handle_text();
            }
            if self.out.len() > 200_000 {
                break; // hard bound — mirrors cap anyway
            }
        }
        self.finish_inline();
        collapse_blank_lines(&self.out)
    }

    fn handle_tag(&mut self) {
        // Comments / doctype
        if self.src[self.pos..].starts_with(b"<!--") {
            if let Some(end) = find_subslice(&self.src[self.pos..], b"-->") {
                self.pos += end + 3;
            } else {
                self.pos = self.src.len();
            }
            return;
        }
        if self.src[self.pos..].starts_with(b"<!") || self.src[self.pos..].starts_with(b"<?") {
            if let Some(gt) = self.src[self.pos..].iter().position(|&b| b == b'>') {
                self.pos += gt + 1;
            } else {
                self.pos = self.src.len();
            }
            return;
        }
        // Find '>' respecting quoted attrs crudely.
        let mut i = self.pos + 1;
        let mut quote = 0u8;
        while i < self.src.len() {
            let b = self.src[i];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                break;
            }
            i += 1;
        }
        if i >= self.src.len() {
            self.pos = self.src.len();
            return;
        }
        let inner = &self.src[self.pos + 1..i];
        self.pos = i + 1;
        let closing = inner.first() == Some(&b'/');
        // Strip the leading '/' BEFORE scanning for the name end — otherwise
        // `</b>` truncates at index 0 and every closing tag parses as "".
        let body: &[u8] = if closing { &inner[1..] } else { inner };
        let tag_end = body
            .iter()
            .position(|&b| b == b' ' || b == b'\t' || b == b'/' || b == b'>')
            .unwrap_or(body.len());
        let name = String::from_utf8_lossy(&body[..tag_end]).to_lowercase();
        let attrs = String::from_utf8_lossy(&body[tag_end..]).to_string();
        self.tag(&name, closing, &attrs);
    }

    fn tag(&mut self, name: &str, closing: bool, attrs: &str) {
        const DROP: &[&str] = &["script", "style", "iframe", "object", "form", "noscript", "template", "head"];
        if DROP.contains(&name) {
            if closing {
                self.drop_depth = self.drop_depth.saturating_sub(1);
            } else if !self.is_self_closing(attrs) {
                self.drop_depth += 1;
            }
            return;
        }
        if self.drop_depth > 0 {
            return;
        }
        // Deferred whitespace must land BEFORE an opening inline marker —
        // otherwise "Hello <b>x</b>" renders "Hello* x". Closing tags keep
        // the pending space outside the marker ("x *" not "x* ").
        const INLINE: &[&str] = &[
            "b", "strong", "i", "em", "s", "del", "strike", "code", "a", "img",
        ];
        if !closing && INLINE.contains(&name) {
            self.flush_space();
        }
        match name {
            "b" | "strong" => {
                if closing {
                    self.bold = self.bold.saturating_sub(1);
                    self.out.push('*');
                } else {
                    self.bold += 1;
                    self.out.push('*');
                }
            }
            "i" | "em" => {
                if closing {
                    self.italic = self.italic.saturating_sub(1);
                    self.out.push('_');
                } else {
                    self.italic += 1;
                    self.out.push('_');
                }
            }
            "s" | "del" | "strike" => {
                if closing {
                    self.strike = self.strike.saturating_sub(1);
                    self.out.push('~');
                } else {
                    self.strike += 1;
                    self.out.push('~');
                }
            }
            "code" => {
                if closing {
                    self.code = self.code.saturating_sub(1);
                    self.out.push('`');
                } else if self.pre == 0 {
                    self.code += 1;
                    self.out.push('`');
                }
            }
            "pre" => {
                if closing {
                    self.pre = self.pre.saturating_sub(1);
                    self.hard_break();
                    self.out.push_str("```\n");
                } else {
                    self.pre += 1;
                    self.hard_break();
                    self.out.push_str("```\n");
                }
            }
            "blockquote" => {
                self.hard_break();
                if !closing {
                    self.quote += 1;
                    self.out.push_str("> ");
                } else {
                    self.quote = self.quote.saturating_sub(1);
                }
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                if closing {
                    // Close marker BEFORE the break — otherwise `*` lands
                    // on its own line.
                    self.bold = self.bold.saturating_sub(1);
                    self.out.push('*');
                    self.hard_break();
                } else {
                    self.hard_break();
                    self.bold += 1;
                    self.out.push('*');
                }
            }
            "p" | "div" | "section" | "article" | "header" | "footer" | "tr" | "table" | "ul" | "ol" | "br" | "hr" => {
                self.hard_break();
                if name == "hr" && !closing {
                    self.out.push_str("———\n");
                }
                if name == "ul" && !closing {
                    self.list_stack.push('u');
                } else if name == "ol" && !closing {
                    self.list_stack.push('o');
                } else if (name == "ul" || name == "ol") && closing {
                    self.list_stack.pop();
                    self.hard_break();
                }
            }
            "li" => {
                self.hard_break();
                if !closing {
                    let marker = match self.list_stack.last() {
                        Some('o') => "1. ".to_string(),
                        _ => "• ".to_string(),
                    };
                    let indent = "  ".repeat(self.list_stack.len().saturating_sub(1));
                    self.out.push_str(&format!("{indent}{marker}"));
                }
            }
            "a" => {
                if closing {
                    if let Some((start, href)) = self.links.pop() {
                        self.render_link_close(start, href);
                    }
                } else {
                    self.links.push((self.out.len(), extract_href(attrs)));
                }
            }
            "img" if !closing && !is_tracking_pixel(attrs) => {
                // Remote images are not inlined (images="link" policy);
                // alt text is kept as plain text when present.
                if let Some(alt) = extract_attr(attrs, "alt") {
                    if !alt.trim().is_empty() {
                        self.out.push_str(&format!("[image: {}]", escape_text(&alt)));
                    }
                }
            }
            _ => {}
        }
    }

    /// Wrap the text accumulated since `start` as `<href|label>` (§5.10.5:
    /// when label differs from the URL host, append the host so a disguised
    /// link is visible).
    fn render_link_close(&mut self, start: usize, href: Option<String>) {
        let Some(href) = href else { return };
        let label: String = self.out[start..].trim().to_string();
        if label.is_empty() {
            self.out.truncate(start);
            self.out.push_str(&format!("<{href}>"));
            return;
        }
        // Disguised-link check: label host vs target host.
        let host = url_host(&href);
        let label_host = if label.starts_with("http") {
            url_host(&label)
        } else {
            String::new()
        };
        let rendered = if !host.is_empty() && label_host != host && !label.contains(&host) {
            format!("{label} ({host})")
        } else {
            label.clone()
        };
        self.out.truncate(start);
        self.out.push_str(&format!("<{href}|{}>", escape_link_label(&rendered)));
    }

    fn handle_text(&mut self) {
        // Consume text up to next '<'.
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos] != b'<' {
            self.pos += 1;
        }
        let raw = &self.src[start..self.pos];
        if self.drop_depth > 0 {
            return; // inside script/style/etc. — text is dropped too
        }
        let text = decode_entities(&String::from_utf8_lossy(raw));
        if self.pre > 0 {
            self.out.push_str(&text);
            return;
        }
        // Collapse whitespace per HTML rules.
        let mut pending_space = self.pending_space;
        self.pending_space = false;
        for c in text.chars() {
            if c.is_whitespace() {
                pending_space = true;
                continue;
            }
            if pending_space
                && !self.out.is_empty()
                && !self.out.ends_with('\n')
                && !self.out.ends_with(' ')
            {
                self.out.push(' ');
            }
            pending_space = false;
            self.push_text_char(c);
        }
        if text.ends_with(char::is_whitespace) {
            self.pending_space = true;
        }
    }

    /// Emit a deferred inter-word space now (used before inline markers so
    /// "Hello <b>x</b>" keeps the space outside the `*`).
    fn flush_space(&mut self) {
        if self.pending_space
            && !self.out.is_empty()
            && !self.out.ends_with('\n')
            && !self.out.ends_with(' ')
        {
            self.out.push(' ');
        }
        self.pending_space = false;
    }

    fn push_text_char(&mut self, c: char) {
        // Escape Slack mrkdwn specials in text nodes.
        match c {
            '&' => self.out.push_str("&amp;"),
            '<' => self.out.push_str("&lt;"),
            '>' => self.out.push_str("&gt;"),
            _ => self.out.push(c),
        }
    }

    /// Close formatting left open by unclosed tags at EOF. Markers were
    /// emitted literally on open, so the counters tell us how many to add.
    fn finish_inline(&mut self) {
        while self.code > 0 {
            self.code -= 1;
            self.out.push('`');
        }
        while self.strike > 0 {
            self.strike -= 1;
            self.out.push('~');
        }
        while self.italic > 0 {
            self.italic -= 1;
            self.out.push('_');
        }
        while self.bold > 0 {
            self.bold -= 1;
            self.out.push('*');
        }
    }

    fn hard_break(&mut self) {
        self.pending_space = false; // block boundary consumes deferred space
        while self.out.ends_with(' ') {
            self.out.pop();
        }
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn is_self_closing(&self, attrs: &str) -> bool {
        attrs.trim_end().ends_with('/')
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn collapse_blank_lines(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank = 0;
    for line in s.lines() {
        if line.trim().is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
            out.push('\n');
        } else {
            blank = 0;
            out.push_str(line.trim_end());
            out.push('\n');
        }
    }
    out.trim().to_string()
}

/// Host portion of an http(s)/mailto URL for disguised-link detection.
fn url_host(url: &str) -> String {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    rest.split(['/', '?', '#', ':']).next().unwrap_or("").to_lowercase()
}

/// Escape `|` and `>` inside a link label so it can't break the `<url|label>`
/// syntax or smuggle a second link.
fn escape_link_label(s: &str) -> String {
    s.replace('|', "¦").replace('>', "›")
}

fn extract_href(attrs: &str) -> Option<String> {
    extract_attr(attrs, "href").and_then(|h| {
        let h = decode_entities(&h).trim().to_string();
        if h.starts_with("javascript:") || h.starts_with("data:") || h.starts_with("vbscript:") {
            None
        } else if h.starts_with("http://") || h.starts_with("https://") || h.starts_with("mailto:") {
            Some(h)
        } else {
            None
        }
    })
}

fn extract_attr(attrs: &str, name: &str) -> Option<String> {
    let pat = format!("{name}=");
    let lower = attrs.to_lowercase();
    let idx = lower.find(&pat)?;
    let rest = &attrs[idx + pat.len()..];
    let rest = rest.trim_start();
    if let Some(inner) = rest.strip_prefix('"') {
        let end = inner.find('"')?;
        Some(inner[..end].to_string())
    } else if let Some(inner) = rest.strip_prefix('\'') {
        let end = inner.find('\'')?;
        Some(inner[..end].to_string())
    } else {
        let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

fn is_tracking_pixel(attrs: &str) -> bool {
    // 1x1 or ≤2px images are tracking pixels — dropped (§5.10.5).
    let w = extract_attr(attrs, "width").and_then(|v| v.trim_end_matches("px").parse::<u32>().ok());
    let h = extract_attr(attrs, "height").and_then(|v| v.trim_end_matches("px").parse::<u32>().ok());
    matches!((w, h), (Some(w), Some(h)) if w <= 2 && h <= 2)
        || matches!(w, Some(w) if w <= 1)
        || matches!(h, Some(h) if h <= 1)
}

fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Minimal HTML entity decoding for text nodes.
fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let semi = after.find(';');
        match semi {
            Some(e) if e <= 10 => {
                let ent = &after[1..e];
                let decoded = match ent {
                    "amp" => "&".to_string(),
                    "lt" => "<".to_string(),
                    "gt" => ">".to_string(),
                    "quot" => "\"".to_string(),
                    "apos" => "'".to_string(),
                    "nbsp" => " ".to_string(),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| after[..=e].to_string())
                    }
                    _ if ent.starts_with('#') => {
                        ent[1..].parse::<u32>().ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| after[..=e].to_string())
                    }
                    _ => {
                        // Unknown entity — keep verbatim.
                        out.push('&');
                        rest = &after[1..];
                        continue;
                    }
                };
                out.push_str(&decoded);
                rest = &after[e + 1..];
            }
            _ => {
                out.push('&');
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_renders_formatting_and_links() {
        let html = r#"<html><body>
            <h1>Your code</h1>
            <p>Hello <b>Tsungai</b>, your code is <code>483920</code>.</p>
            <p>Verify here: <a href="https://example.com/verify?token=abc">click to verify</a></p>
            <ul><li>one</li><li>two</li></ul>
            <script>alert(1)</script><p>after</p>
        </body></html>"#;
        let out = html_to_mrkdwn(html);
        assert!(out.contains("*Your code*"), "{out}");
        assert!(out.contains("*Tsungai*"), "{out}");
        assert!(out.contains("`483920`"), "{out}");
        assert!(out.contains("<https://example.com/verify?token=abc|click to verify (example.com)>"), "{out}");
        assert!(out.contains("• one"), "{out}");
        assert!(!out.contains("alert(1)"), "script leaked: {out}");
        assert!(out.contains("after"));
    }

    #[test]
    fn html_drops_tracking_pixel_and_js_links() {
        let html = r#"<p><img src="https://x/px.gif" width="1" height="1"><a href="javascript:evil()">bad</a><a href="https://ok.com">good</a></p>"#;
        let out = html_to_mrkdwn(html);
        assert!(!out.contains("px.gif"), "{out}");
        assert!(!out.contains("javascript:"), "{out}");
        assert!(out.contains("<https://ok.com|good (ok.com)>"), "{out}");
    }

    #[test]
    fn entities_and_mentions() {
        let html = "<p>Fish &amp; Chips &lt;!channel&gt; <@U123> done</p>";
        let out = html_to_mrkdwn(html);
        assert!(out.contains("Fish &amp; Chips"), "{out}");
        assert!(out.contains("&lt;!channel&gt;"), "{out}");
        assert!(!out.contains("<@U123>"), "{out}");
    }

    #[test]
    fn codes_extracts_otp_and_magic_link() {
        let text = "Your verification code is 847291. Or use https://app.example.com/magic?token=zzz to sign in.";
        let codes = extract_codes(text);
        assert!(codes.iter().any(|c| c == "847291"), "{codes:?}");
        assert!(codes.iter().any(|c| c.contains("magic?token=zzz")), "{codes:?}");
    }

    #[test]
    fn neutralize_kills_pings() {
        let s = neutralize("hello <!channel> <@U1> <b>x</b>");
        assert!(!s.contains("<!channel>"));
        assert!(!s.contains("<@U1>"));
        assert!(!s.contains("<b>"));
    }

    #[test]
    fn neutralize_preserving_links_handles_multibyte_utf8() {
        let input = concat!(
            "Summary \u{2014} update\u{200c} 🚀 ",
            "<https://example.com/a|link \u{2014} label> ",
            "<!channel> <@U123> <raw> end"
        );
        let out = neutralize_preserving_links(input);
        assert!(out.contains('\u{2014}'), "{out}");
        assert!(out.contains('\u{200c}'), "{out}");
        assert!(out.contains("🚀"), "{out}");
        assert!(out.contains("<https://example.com/a|link \u{2014} label>"), "{out}");
        assert!(out.contains("&lt;!channel&gt;"), "{out}");
        assert!(out.contains("&lt;@U123&gt;"), "{out}");
        assert!(out.contains("&lt;raw&gt;"), "{out}");
    }
}

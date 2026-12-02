//! Slack slash commands (§6.4): `/t3logs`, `/t3status`, `/t3mute`, `/t3ack`.
//! Command names carry the `t3` prefix because Slack rejects workspace-wide
//! collisions on bare names like `/status` and `/mute`.
//!
//! Socket Mode delivers `slash_commands` envelopes; the Slack adapter parses
//! them into [`InteractiveEvent`]s with `action_id = "slash:<command>"`.
//! Replies go back through the command's `response_url` as **ephemeral**
//! messages — visible only to the invoking operator. Non-operators are
//! refused before any work happens.

use crate::pending_actions;
use serde_json::json;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use t3rnel_channels::types::InteractiveEvent;
use t3rnel_conversations::silence::SilenceStore;
use t3rnel_kernel::T3rnelKernel;
use tracing::warn;

const MAX_LOG_LINES: usize = 50;
const LOG_LOOKBACK: &str = "2 hours ago";
/// Slash commands are rate-limited (§6.4): at most this many per user per
/// minute — they can fork journalctl and write state files.
const MAX_COMMANDS_PER_MIN: usize = 10;
/// `/t3ack` default suppression window.
const ACK_DEFAULT_TTL: chrono::Duration = chrono::Duration::hours(24);

/// Entry point — called from the interactive handler for `slash:*` events.
pub async fn handle(ev: InteractiveEvent, kernel: &T3rnelKernel) {
    let command = ev.action_id.strip_prefix("slash:").unwrap_or("").to_string();
    let response_url = ev
        .raw
        .get("response_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if !is_operator(kernel, &ev.user_id) {
        respond(&response_url, "Only operators can use slash commands.").await;
        return;
    }
    if rate_limited(&ev.user_id) {
        respond(&response_url, "Slow down — max 10 commands per minute.").await;
        return;
    }

    let args = ev.value.trim().to_string();
    let reply = match command.trim_start_matches('/').to_lowercase().as_str() {
        "t3logs" => cmd_logs(&args).await,
        "t3status" => cmd_status(kernel).await,
        "t3mute" => cmd_mute(&args, kernel, &ev.user_id),
        "t3ack" => cmd_ack(&args, kernel, &ev.user_id),
        _ => format!(
            "Unknown command `/{command}`. Available: `/t3logs <source> [lines] [level]`, `/t3status`, `/t3mute`, `/t3ack`."
        ),
    };
    respond(&response_url, &reply).await;
}

fn is_operator(kernel: &T3rnelKernel, slack_user_id: &str) -> bool {
    kernel
        .config
        .conversations
        .operators
        .get("slack")
        .map(|ops| ops.contains_key(slack_user_id))
        .unwrap_or(false)
}

async fn respond(response_url: &str, text: &str) {
    if response_url.is_empty() {
        warn!("slash command: no response_url in payload");
        return;
    }
    let body = json!({
        "response_type": "ephemeral",
        "text": text,
    });
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "slash command: http client build failed");
            return;
        }
    };
    match client.post(response_url).json(&body).send().await {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => warn!(status = %r.status(), "slash command: response_url refused"),
        Err(e) => warn!(error = %e, "slash command: response_url unreachable"),
    }
}

/// `/t3logs <source> [lines] [level]` — last N warn+ lines for a journald
/// unit, scrubbed, ephemeral (§6.4, §8.6).
async fn cmd_logs(args: &str) -> String {
    let mut parts = args.split_whitespace();
    let Some(source) = parts.next() else {
        return "Usage: `/t3logs <source> [lines] [level]` — e.g. `/t3logs t3rnel-daemon 30 error`."
            .to_string();
    };
    let lines: usize = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20)
        .clamp(1, MAX_LOG_LINES);
    let min_level = parts.next().unwrap_or("warn").to_lowercase();
    let min_sev = match min_level.as_str() {
        "debug" => t3rnel_conversations::Severity::Debug,
        "info" => t3rnel_conversations::Severity::Info,
        "warn" | "warning" => t3rnel_conversations::Severity::Warn,
        "error" => t3rnel_conversations::Severity::Error,
        _ => {
            return format!("Bad level `{min_level}` — use debug|info|warn|error.");
        }
    };

    let unit = resolve_unit(source);
    let output = tokio::process::Command::new("journalctl")
        .args([
            "--user-unit", &unit,
            "-u", &unit,
            "--since", LOG_LOOKBACK,
            "--no-pager",
            "-o", "cat",
        ])
        .output()
        .await;
    let Ok(output) = output else {
        return format!("journalctl failed for `{unit}`.");
    };
    if !output.status.success() {
        return format!("No journald unit `{unit}` (or journalctl error).");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut kept: Vec<String> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| {
            t3rnel_telemetry::journald::classify_level(l) >= min_sev
        })
        .map(|l| l.trim().to_string())
        .collect();
    if kept.len() > lines {
        kept.drain(0..kept.len() - lines);
    }
    if kept.is_empty() {
        return format!("No {min_level}+ lines for `{unit}` in the last {LOG_LOOKBACK}.");
    }

    // Scrub secrets before anything leaves the host (§4.6).
    let mut env = t3rnel_conversations::Envelope::new(
        t3rnel_conversations::Source::Core,
        "logs.pull",
    );
    env.body = kept.join("\n");
    let scrub = t3rnel_conversations::scrub::scrub_envelope(&mut env);
    let mut reply = format!(
        "*{unit}* — last {} {min_level}+ line(s) ({LOG_LOOKBACK})\n```\n{}\n```",
        kept.len(),
        env.body
    );
    if scrub.redactions > 0 {
        reply.push_str(&format!("\n_({} secret(s) redacted)_", scrub.redactions));
    }
    // Slack text cap safety: keep under ~3900 chars.
    if reply.len() > 3900 {
        reply = format!("{}\n…(truncated)", &reply[..3800]);
    }
    reply
}

/// `/t3status` — daemon + pending approvals + outbox snapshot (§6.4).
async fn cmd_status(kernel: &T3rnelKernel) -> String {
    let pending = pending_actions::list_pending()
        .into_iter()
        .filter(|p| matches!(p.state, pending_actions::PendingState::Pending))
        .count();
    let silenced = silence_store(kernel)
        .active(chrono::Utc::now())
        .len();
    format!(
        "*T3rnel status*\n• pending approvals: {pending}\n• active silences: {silenced}\n• home: {}\n• vault: {}",
        kernel.config.home_dir.display(),
        if kernel.config.vault.enabled { "enabled" } else { "disabled" },
    )
}

/// `/t3mute <route> <duration>` — suppress deliveries for a route until the
/// duration expires (§6.4). Route name, `platform:#channel` dest, or bare
/// `#channel` all work. `/t3mute` alone lists active route silences.
fn cmd_mute(args: &str, kernel: &T3rnelKernel, user: &str) -> String {
    let store = silence_store(kernel);
    let mut parts = args.split_whitespace();
    let Some(route) = parts.next() else {
        let active: Vec<String> = store
            .active(chrono::Utc::now())
            .into_iter()
            .filter(|e| e.key.starts_with("route:"))
            .map(|e| format!("`{}` until {}", e.key, e.until.format("%H:%MZ")))
            .collect();
        return if active.is_empty() {
            "No active route mutes. Usage: `/t3mute <route> <duration>` — e.g. `/t3mute jobs 2h`.".into()
        } else {
            format!("*Muted routes*\n{}", active.join("\n"))
        };
    };
    let duration_arg = parts.next().unwrap_or("");
    let Some(ttl) = parse_duration_arg(duration_arg) else {
        return format!(
            "Usage: `/t3mute <route> <duration>` — e.g. `/t3mute {route} 2h`. Duration: `30m`, `2h`, `1d` (`90s` ok)."
        );
    };
    let key = format!("route:{route}");
    let entry = store.add(&key, ttl, user, "");
    format!(
        "Muted `{key}` until {} ({}). Deliveries audit as `muted` — nothing is sent.",
        entry.until.format("%Y-%m-%d %H:%MZ"),
        human_duration(ttl)
    )
}

/// `/t3ack <signature> [duration]` — acknowledge a telemetry alert signature
/// so it stops re-firing for the window (§6.4). The signature is the
/// normalized text shown in the alert title. Default window 24h; a trailing
/// `30m`/`2h`/`1d` overrides it.
fn cmd_ack(args: &str, kernel: &T3rnelKernel, user: &str) -> String {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return "Usage: `/t3ack <signature> [duration]` — e.g. `/t3ack \"error connecting to db\" 4h`.".into();
    }
    // A trailing unit-suffixed token is the duration override; anything
    // else is part of the signature (signatures may contain spaces).
    let (signature, ttl) = match trimmed.rsplit_once(' ') {
        Some((sig, tail)) if parse_duration_arg(tail).is_some() => {
            (sig.trim().to_string(), parse_duration_arg(tail).unwrap())
        }
        _ => (trimmed.to_string(), ACK_DEFAULT_TTL),
    };
    if signature.is_empty() {
        return "Usage: `/t3ack <signature> [duration]`.".into();
    }
    let key = format!("sig:{signature}");
    let entry = silence_store(kernel).add(&key, ttl, user, "");
    format!(
        "Acknowledged `{signature}` — matching alerts suppressed until {} ({}).",
        entry.until.format("%Y-%m-%d %H:%MZ"),
        human_duration(ttl)
    )
}

fn silence_store(kernel: &T3rnelKernel) -> SilenceStore {
    SilenceStore::new(
        kernel
            .config
            .home_dir
            .join("conversations")
            .join("silences.json"),
    )
}

/// Parse `90s`/`30m`/`2h`/`1d`; a bare number means minutes. Returns None
/// for empty/invalid/zero.
fn parse_duration_arg(s: &str) -> Option<chrono::Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num, secs_per) = match s.chars().last()? {
        's' => (&s[..s.len() - 1], 1i64),
        'm' => (&s[..s.len() - 1], 60),
        'h' => (&s[..s.len() - 1], 3600),
        'd' => (&s[..s.len() - 1], 86400),
        c if c.is_ascii_digit() => (s, 60),
        _ => return None,
    };
    let n: i64 = num.parse().ok()?;
    if n <= 0 {
        return None;
    }
    chrono::Duration::try_seconds(n.checked_mul(secs_per)?)
}

fn human_duration(d: chrono::Duration) -> String {
    let secs = d.num_seconds();
    if secs >= 86400 && secs % 86400 == 0 {
        format!("{}d", secs / 86400)
    } else if secs >= 3600 && secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Per-user sliding-window rate limit (§6.4).
fn rate_limited(user: &str) -> bool {
    static HITS: OnceLock<Mutex<std::collections::HashMap<String, Vec<Instant>>>> =
        OnceLock::new();
    let map = HITS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    let hits = map.entry(user.to_string()).or_default();
    let cutoff = Instant::now() - std::time::Duration::from_secs(60);
    hits.retain(|t| *t > cutoff);
    if hits.len() >= MAX_COMMANDS_PER_MIN {
        return true;
    }
    hits.push(Instant::now());
    false
}

/// Accept `unit:t3rnel-x`, `t3rnel-x`, `t3rnel-x.service`, or a bare name.
fn resolve_unit(source: &str) -> String {
    let s = source.strip_prefix("unit:").unwrap_or(source);
    if s.ends_with(".service") {
        s.to_string()
    } else if s.contains('.') {
        format!("{s}.service")
    } else {
        format!("{s}.service")
    }
}

/// Route `slash:*` interactive events here from the approval handler.
pub fn is_slash(ev: &InteractiveEvent) -> bool {
    ev.action_id.starts_with("slash:")
}

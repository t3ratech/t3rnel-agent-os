//! HTTP/WebSocket API server for the T3rnel Agent OS daemon.
//!
//! Exposes agent management, status, and chat via JSON REST endpoints.
//! The kernel runs in-process; the CLI connects over HTTP.

/// Decode percent-encoded strings (e.g. `%2B` → `+`).
/// Used to normalise `?token=` values that browsers encode with `encodeURIComponent`.
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub mod approvals_surface;
pub mod slash_commands;
pub mod channel_bridge;
pub mod conversations;
pub mod conversations_core;
pub mod grpc;
pub mod llm_key_routes;
pub mod llm_routes;
pub mod mail_mirror;
pub mod memory_bridge;
pub mod memory_routes;
pub mod middleware;
pub mod openai_compat;
pub mod pending_actions;
pub mod plugin_admin;
pub mod team_store;
pub mod pb {
    tonic::include_proto!("t3rnel.v1");
}
pub mod rate_limiter;
pub mod routes;
pub mod server;
pub mod session_auth;
pub mod session_bridge;
pub mod social_digest;
pub mod social_fabric;
pub mod video_scoreboard;
pub mod stream_chunker;
pub mod stream_dedup;
pub mod types;
pub mod webchat;
pub mod ws;

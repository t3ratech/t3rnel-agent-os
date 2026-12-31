//! `t3rnel keys`: list the AI keys and change how they are used.

use crate::{daemon_client, daemon_json, prompt_input, require_daemon, ui};
use clap::{Subcommand, ValueEnum};
use reqwest::blocking::RequestBuilder;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum KeysCommands {
    /// List every key, in the order of use (the default).
    List,
    /// Add a key or replace its value, which is asked for.
    Set {
        /// GEMINI_API_KEY for the first key, GEMINI_API_KEY_2 for the second, and so on.
        name: String,
        /// The account it belongs to, such as an e-mail address.
        #[arg(long)]
        account: Option<String>,
    },
    /// Use a key.
    On { name: String },
    /// Do not use a key, but keep it.
    Off { name: String },
    /// Put a key at a place in the order: 1 is used first.
    Move { name: String, place: usize },
    /// Set the account shown for a key.
    Account { name: String, account: String },
    /// Say what using a key costs.
    Tier { name: String, tier: Tier },
    /// Keep a key for some callers only. Without callers, everyone may use it.
    Reserve { name: String, callers: Vec<String> },
    /// Try a key with one small real call, also when it was rejected before.
    Test { name: String },
    /// Remove a key.
    Remove { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Tier {
    Free,
    Paid,
    Unknown,
}

pub fn run(command: Option<KeysCommands>) {
    let base = require_daemon("keys");
    let client = daemon_client();
    let url = |name: &str, action: &str| format!("{base}/api/llm/keys/{name}{action}");
    let change = |name: &str, body: Value| finish(client.patch(url(name, "")).json(&body));
    match command.unwrap_or(KeysCommands::List) {
        KeysCommands::List => {
            let body = send(client.get(format!("{base}/api/llm/keys")));
            print!(
                "{}",
                table(body["keys"].as_array().map_or(&[], Vec::as_slice))
            );
        }
        KeysCommands::Set { name, account } => {
            let value = prompt_input(&format!("Enter the key for {name}: "));
            let body = json!({ "value": value, "account": account });
            finish(client.put(url(&name, "/value")).json(&body));
        }
        KeysCommands::On { name } => change(&name, json!({ "enabled": true })),
        KeysCommands::Off { name } => change(&name, json!({ "enabled": false })),
        KeysCommands::Move { name, place } => change(&name, json!({ "order": place })),
        KeysCommands::Account { name, account } => change(&name, json!({ "account": account })),
        KeysCommands::Tier { name, tier } => {
            let tier = match tier {
                Tier::Free => "free",
                Tier::Paid => "paid",
                Tier::Unknown => "unknown",
            };
            change(&name, json!({ "tier": tier }));
        }
        KeysCommands::Reserve { name, callers } => {
            change(&name, json!({ "reserved_for": callers }));
        }
        KeysCommands::Test { name } => {
            let body = send(client.post(url(&name, "/test")));
            if body["ok"] != true {
                let reason = body["message"].as_str().unwrap_or("it did not answer");
                ui::error(&format!("{name}: {reason}"));
                std::process::exit(1);
            }
            ui::success(&format!("{name} works"));
        }
        KeysCommands::Remove { name } => {
            send(client.delete(url(&name, "")));
            ui::success(&format!("{name} is removed"));
        }
    }
}

/// Send a request; when it is refused, print why and stop.
fn send(request: RequestBuilder) -> Value {
    let body = daemon_json(request.send());
    let error = &body["error"];
    if !error.is_null() {
        let message = error["message"].as_str().or(error.as_str());
        ui::error(message.unwrap_or("The daemon refused the request"));
        std::process::exit(1);
    }
    body
}

/// Send a change and print the key as it is now.
fn finish(request: RequestBuilder) {
    let body = send(request);
    print!("{}", table(std::slice::from_ref(&body["key"])));
}

fn table(keys: &[Value]) -> String {
    if keys.is_empty() {
        return "No AI keys are set. Add one with: t3rnel keys set GEMINI_API_KEY\n".to_string();
    }
    let mut rows = vec![["PROVIDER", "#", "KEY", "ACCOUNT", "STATE", "COST"].map(String::from)];
    rows.extend(keys.iter().map(|key| {
        let text = |field: &str| key[field].as_str().unwrap_or("-").to_string();
        let mut state = text("state");
        if let ("quota_used", Some(at)) = (state.as_str(), key["resets_at"].as_str()) {
            // 2026-12-31T08:00:00Z: the day and the minute are enough.
            state = format!(
                "out until {} UTC",
                at.get(..16).unwrap_or(at).replace('T', " ")
            );
        }
        let place = key["order"].to_string();
        [
            text("provider"),
            place,
            text("name"),
            text("account"),
            state,
            text("tier"),
        ]
    }));
    let width = |column: usize| rows.iter().map(|row| row[column].chars().count()).max();
    let widths: Vec<usize> = (0..6).map(|column| width(column).unwrap_or(0)).collect();
    rows.iter()
        .map(|row| {
            let cells = row.iter().zip(&widths);
            let line: Vec<String> = cells
                .map(|(cell, width)| format!("{cell:<width$}"))
                .collect();
            format!("{}\n", line.join("  ").trim_end())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_lines_up_and_shows_when_a_key_returns() {
        let keys = [
            json!({"provider": "gemini", "order": 1, "name": "GEMINI_API_KEY",
                   "account": "one@example.com", "state": "quota_used",
                   "resets_at": "2027-01-01T08:00:00Z", "tier": "free"}),
            json!({"provider": "gemini", "order": 2, "name": "GEMINI_API_KEY_2",
                   "account": null, "state": "working", "resets_at": null, "tier": "unknown"}),
        ];
        let expected = "\
PROVIDER  #  KEY               ACCOUNT          STATE                           COST
gemini    1  GEMINI_API_KEY    one@example.com  out until 2027-01-01 08:00 UTC  free
gemini    2  GEMINI_API_KEY_2  -                working                         unknown
";
        assert_eq!(table(&keys), expected);
    }

    #[test]
    fn without_keys_it_says_how_to_add_one() {
        assert!(table(&[]).contains("t3rnel keys set"));
    }
}

//! `t3rnel plugin …` — plugin lifecycle and release signing.
//!
//! Lifecycle commands are thin clients of the daemon's `/api/plugins/*` admin
//! routes. `keygen` and `sign` run locally through the shared signing library
//! (`t3rnel_runtime::plugin_sign`), the same code `cargo xtask plugin-sign` uses.

use crate::{daemon_client, daemon_json, require_daemon};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use t3rnel_runtime::plugin_sign::{package_plugin, ReleaseSigner};

#[derive(Subcommand)]
pub enum PluginCommands {
    /// List installed plugins.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Install a signed plugin package directory.
    Install {
        /// Package directory produced by `t3rnel plugin sign`.
        package: PathBuf,
        /// Accept unsigned/dev packages (the daemon may still refuse).
        #[arg(long)]
        dev: bool,
    },
    /// Update an installed plugin from a newer package directory.
    Update {
        package: PathBuf,
        #[arg(long)]
        dev: bool,
    },
    /// Roll a plugin back to its previous version.
    Rollback { id: String },
    /// Uninstall a plugin (stops it first).
    Remove { id: String },
    /// Show one plugin's record.
    Show { id: String },
    /// Show a plugin's runtime status (running, restarts, quarantine).
    Status { id: String },
    /// Start a plugin process.
    Start { id: String },
    /// Stop a plugin process.
    Stop { id: String },
    /// Restart a plugin process.
    Restart { id: String },
    /// Clear a plugin's crash-loop quarantine.
    ClearQuarantine { id: String },
    /// Generate a release signing keypair.
    Keygen {
        /// Directory that receives release-signing.key and release-signing.pub.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Build and sign an installable package from a plugin source directory.
    Sign {
        #[arg(long)]
        src: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Signing key file (32-byte seed). Give this or --key-env.
        #[arg(long, conflicts_with = "key_env")]
        key: Option<PathBuf>,
        /// Environment variable holding the hex seed.
        #[arg(long)]
        key_env: Option<String>,
        /// Bind the package to the account of this t3rnel home.
        #[arg(long)]
        account_home: Option<PathBuf>,
    },
}

pub fn run(cmd: PluginCommands) {
    match cmd {
        PluginCommands::List { json } => {
            let body = get("plugin list", "/api/plugins");
            if json {
                print_json(&body);
            } else {
                print_list(&body);
            }
        }
        PluginCommands::Install { package, dev } => {
            let body = post(
                "plugin install",
                "/api/plugins/install",
                Some(package_body(&package, dev)),
            );
            print_json(&body);
        }
        PluginCommands::Update { package, dev } => {
            let id = manifest_id(&package);
            let body = post(
                "plugin update",
                &format!("/api/plugins/{id}/update"),
                Some(package_body(&package, dev)),
            );
            print_json(&body);
        }
        PluginCommands::Rollback { id } => {
            print_json(&post(
                "plugin rollback",
                &format!("/api/plugins/{id}/rollback"),
                None,
            ));
        }
        PluginCommands::Remove { id } => {
            let base = require_daemon("plugin remove");
            let body = daemon_json(
                daemon_client()
                    .delete(format!("{base}/api/plugins/{id}"))
                    .send(),
            );
            print_json(&body);
        }
        PluginCommands::Show { id } => {
            print_json(&get("plugin show", &format!("/api/plugins/{id}")))
        }
        PluginCommands::Status { id } => {
            print_json(&get("plugin status", &format!("/api/plugins/{id}/status")))
        }
        PluginCommands::Start { id } => print_json(&post(
            "plugin start",
            &format!("/api/plugins/{id}/start"),
            None,
        )),
        PluginCommands::Stop { id } => {
            print_json(&post("plugin stop", &format!("/api/plugins/{id}/stop"), None))
        }
        PluginCommands::Restart { id } => print_json(&post(
            "plugin restart",
            &format!("/api/plugins/{id}/restart"),
            None,
        )),
        PluginCommands::ClearQuarantine { id } => print_json(&post(
            "plugin clear-quarantine",
            &format!("/api/plugins/{id}/clear-quarantine"),
            None,
        )),
        PluginCommands::Keygen { dir } => match ReleaseSigner::generate(&dir) {
            Ok(signer) => {
                println!("release signing keypair written to {}", dir.display());
                println!("signer pubkey (hex): {}", signer.pubkey_hex());
                println!(
                    "add to config.toml: plugin_trusted_signers = [\"{}\"]",
                    signer.pubkey_hex()
                );
            }
            Err(e) => fail(&format!("plugin keygen failed: {e}")),
        },
        PluginCommands::Sign {
            src,
            out,
            key,
            key_env,
            account_home,
        } => {
            let signer = match (key, key_env) {
                (Some(file), None) => ReleaseSigner::load(&file),
                (None, Some(var)) => match std::env::var(&var) {
                    Ok(hex) => ReleaseSigner::from_seed_hex(&hex),
                    Err(_) => fail(&format!("environment variable {var} is not set")),
                },
                _ => fail("give exactly one of --key <file> or --key-env <VAR>"),
            };
            let signer = signer.unwrap_or_else(|e| fail(&format!("cannot load signing key: {e}")));
            match package_plugin(&src, &out, &signer, account_home.as_deref()) {
                Ok(r) => {
                    println!("packaged {} {}", r.plugin_id, r.version);
                    println!("package: {}", r.package_dir.display());
                    println!("signer pubkey (hex): {}", r.signer_pubkey);
                    if r.account_bound {
                        println!("bound to the account of the given home");
                    }
                }
                Err(e) => fail(&format!("plugin sign failed: {e}")),
            }
        }
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn get(command: &str, path: &str) -> serde_json::Value {
    let base = require_daemon(command);
    daemon_json(daemon_client().get(format!("{base}{path}")).send())
}

fn post(command: &str, path: &str, body: Option<serde_json::Value>) -> serde_json::Value {
    let base = require_daemon(command);
    let req = daemon_client().post(format!("{base}{path}"));
    let req = match body {
        Some(b) => req.json(&b),
        None => req,
    };
    daemon_json(req.send())
}

/// The daemon reads the package from its own filesystem, so send an absolute path.
fn package_body(package: &Path, dev: bool) -> serde_json::Value {
    let abs = std::fs::canonicalize(package)
        .unwrap_or_else(|e| fail(&format!("cannot resolve {}: {e}", package.display())));
    serde_json::json!({ "package_path": abs.to_string_lossy(), "dev_mode": dev })
}

/// Plugin id from the package's own manifest (the update route is keyed by it).
fn manifest_id(package: &Path) -> String {
    let path = package.join("manifest.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| fail(&format!("cannot read {}: {e}", path.display())));
    let v: serde_json::Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| fail(&format!("{} is not valid JSON: {e}", path.display())));
    v["id"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| fail(&format!("{} has no \"id\"", path.display())))
}

fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn print_list(body: &serde_json::Value) {
    let items = body
        .as_array()
        .or_else(|| body["plugins"].as_array())
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        println!("No plugins installed.");
        return;
    }
    println!("{:<32} {:<12} STATE", "ID", "VERSION");
    println!("{}", "-".repeat(60));
    for p in items {
        println!(
            "{:<32} {:<12} {}",
            p["id"].as_str().unwrap_or("?"),
            p["version"].as_str().unwrap_or("?"),
            p["state"].as_str().or(p["status"].as_str()).unwrap_or("")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_renders_both_array_shapes() {
        // Must not panic on either a bare array or {"plugins": [...]}.
        print_list(&serde_json::json!([{"id":"a","version":"1"}]));
        print_list(&serde_json::json!({"plugins":[{"id":"a","version":"1"}]}));
        print_list(&serde_json::json!({}));
    }

    #[test]
    fn manifest_id_reads_id_field() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("manifest.json"), r#"{"id":"demo"}"#).unwrap();
        assert_eq!(manifest_id(d.path()), "demo");
    }

    #[test]
    fn keygen_then_load_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let s = ReleaseSigner::generate(d.path()).unwrap();
        let loaded = ReleaseSigner::load(&d.path().join("release-signing.key")).unwrap();
        assert_eq!(s.pubkey_hex(), loaded.pubkey_hex());
        // Refuses to overwrite an existing key.
        assert!(ReleaseSigner::generate(d.path()).is_err());
    }
}

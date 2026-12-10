//! `t3rnel-model-watch`: test every model the templates declare, drop the ones that are gone for
//! good, publish the registry, and say what changed. Changes nothing unless `--apply` is given.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use t3rnel_model_watch as mw;

#[derive(Parser)]
#[command(version, about = "Finds retired or unreachable models and routes around them")]
struct Args {
    /// The category templates (fallback chains and providers).
    #[arg(long, default_value = "config/category-templates.toml")]
    templates: PathBuf,
    /// Extra providers and roles to watch (a local gateway, a plugin's pinned models): the operator's
    /// own file, in the format of `mw::parse_extra`. Optional.
    #[arg(long)]
    extra: Option<PathBuf>,
    /// A KEY=VALUE file with the provider keys; the process environment overrides it.
    #[arg(long)]
    env_file: Option<PathBuf>,
    /// Where to write the report (JSON). Only with --apply.
    #[arg(long)]
    report: Option<PathBuf>,
    /// Where to write the registry (JSON). Only with --apply.
    #[arg(long)]
    registry: Option<PathBuf>,
    /// Make the changes (rewrite the templates, write the files, send the message).
    #[arg(long)]
    apply: bool,
    /// WhatsApp gateway base URL, e.g. http://127.0.0.1:3009
    #[arg(long)]
    notify_gateway: Option<String>,
    /// Recipients, comma separated (or MODEL_WATCH_NOTIFY_TO).
    #[arg(long, value_delimiter = ',')]
    notify_to: Vec<String>,
    #[arg(long, default_value_t = 8)]
    workers: usize,
    /// Stop starting new test calls after this long; what is left is reported as untested.
    #[arg(long, default_value_t = 600)]
    budget_secs: u64,
    #[arg(long, default_value_t = 25)]
    timeout_secs: u64,
}

fn read_env_file(path: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.insert(k.trim().to_string(), v.trim().trim_matches(['"', '\'']).to_string());
        }
    }
    out
}

fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp-model-watch");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(tmp, path)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let text = match std::fs::read_to_string(&args.templates) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("model-watch: cannot read {}: {e}", args.templates.display());
            return ExitCode::from(1);
        }
    };
    let mut env = args.env_file.as_deref().map(read_env_file).unwrap_or_default();
    env.extend(std::env::vars());

    let mut providers = mw::parse_providers(&text);
    let declared = mw::parse_declared(&text);
    let mut targets = mw::targets(&declared);
    let mut extra_roles = Vec::new();
    if let Some(path) = &args.extra {
        match std::fs::read_to_string(path) {
            Ok(extra) => {
                let (ps, roles) = mw::parse_extra(&extra);
                providers.extend(ps);
                targets.extend(mw::role_targets(&roles));
                targets.sort();
                targets.dedup();
                extra_roles = roles;
            }
            Err(e) => eprintln!("model-watch: cannot read {}: {e}", path.display()),
        }
    }
    let verdicts = mw::run_probes(
        targets,
        &providers,
        &env,
        args.workers,
        Duration::from_secs(args.budget_secs),
        Duration::from_secs(args.timeout_secs),
    )
    .await;
    let mut plan = mw::plan(&declared, &verdicts);
    let found = mw::discover_embeddings(
        &declared,
        &providers,
        &env,
        &verdicts,
        &plan,
        Duration::from_secs(args.timeout_secs),
        12,
    )
    .await;
    plan.discovered = found.iter().map(mw::Found::label).collect();
    if let (Some(first), Some(s)) = (plan.discovered.first(), plan.switches.iter_mut().find(|s| s.category == "embeddings")) {
        s.to = first.clone();
    }
    // The text as it will be after the change, and what is known about every model in it.
    let final_text = mw::add_embedding_heads(&mw::apply(&text, &plan.prune_lines), &found, &providers);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for v in verdicts.values() {
        *counts.entry(format!("{:?}", v.class).to_lowercase()).or_default() += 1;
    }
    // The registry as it will be written, and what changed for the extra roles since the last one.
    let mut known = verdicts.clone();
    for f in &found {
        known.insert(
            (f.provider.clone(), f.model.clone()),
            mw::Verdict { class: mw::Class::Ok, status: Some(200), detail: String::new(), dims: f.dims },
        );
    }
    let mut reg = mw::registry(&mw::parse_declared(&final_text), &providers, &known, &mw::Plan::default(), now);
    let previous: Option<serde_json::Value> = args
        .registry
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok());
    plan.role_switches = mw::extend_registry(&mut reg, &extra_roles, &providers, &known, previous.as_ref());
    let message = mw::notification(&plan);

    let results: Vec<_> = verdicts
        .iter()
        .map(|((p, m), v)| serde_json::json!({"provider": p, "model": m, "class": v.class, "status": v.status, "detail": v.detail, "dims": v.dims}))
        .collect();
    let report = serde_json::json!({
        "generated_at": now, "applied": args.apply, "counts": counts, "pruned": plan.pruned,
        "switches": plan.switches, "discovered": plan.discovered, "role_switches": plan.role_switches, "dead_chains": plan.dead_chains,
        "suspect_providers": plan.suspect_providers, "results": results,
    });

    if args.apply {
        if final_text != text {
            if let Err(e) = write_atomic(&args.templates, &final_text) {
                eprintln!("model-watch: cannot rewrite {}: {e}", args.templates.display());
                return ExitCode::from(1);
            }
        }
        if let Some(p) = &args.report {
            let _ = write_atomic(p, &serde_json::to_string_pretty(&report).unwrap_or_default());
        }
        if let Some(p) = &args.registry {
            let _ = write_atomic(p, &serde_json::to_string_pretty(&reg).unwrap_or_default());
        }
        let mut to = args.notify_to.clone();
        if to.is_empty() {
            to = std::env::var("MODEL_WATCH_NOTIFY_TO")
                .or_else(|_| env.get("MODEL_WATCH_NOTIFY_TO").cloned().ok_or(()))
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let (Some(msg), Some(gw)) = (&message, &args.notify_gateway) {
            let sent = mw::notify(gw, &to, msg).await;
            println!("model-watch: notified {sent}/{} recipient(s)", to.len());
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    }
    println!(
        "model-watch: {} tested ({}), {} dropped, {} switched, {} found, {} dead chain(s), {} suspect provider(s){}",
        verdicts.len(),
        counts.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "),
        plan.pruned.len(),
        plan.switches.len(),
        plan.discovered.len(),
        plan.dead_chains.len(),
        plan.suspect_providers.len(),
        if args.apply { "" } else { " [dry run]" }
    );
    if plan.dead_chains.is_empty() && plan.suspect_providers.is_empty() && !plan.role_switches.iter().any(|s| s.to.is_none()) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

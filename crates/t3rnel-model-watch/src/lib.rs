//! Model Watch: finds models that were retired, can no longer be reached or are no longer
//! allowed, before an agent trips over them, and routes around them without anyone having to
//! act.
//!
//! It reads the fallback chains in `category-templates.toml`, test-calls every distinct model
//! the way it is really used (chat or embedding), drops the ones that are gone for good,
//! writes a plain registry file other programs can read, and says what it changed.
//!
//! Only permanent failures remove a model (`gone`, `not_found`). A rate limit, an empty
//! wallet, a bad key or a network error is temporary and never removes anything. If nearly
//! every model of one provider looks dead the provider itself is suspect (wrong address, bad
//! key scope) and nothing of it is removed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// What a test call showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// It answered.
    Ok,
    /// A temporary limit; try later.
    RateLimited,
    /// Needs money or a plan.
    NoCredits,
    /// The vendor retired it.
    Gone,
    /// This account cannot call it (unknown, or no access).
    NotFound,
    /// The key is bad or lacks scope.
    Auth,
    /// No answer at all.
    Network,
    /// It answered, but complained about the shape of the request (an image, translation or
    /// reranking model asked to chat). A retired model says so; this one is alive.
    Reachable,
    /// Anything else.
    Other,
    /// Not tested (no key, unusable address, out of time).
    Unprobed,
}

impl Class {
    /// Permanent failures: the only ones that remove a model.
    pub fn is_dead(self) -> bool {
        matches!(self, Class::Gone | Class::NotFound)
    }
}

const GONE_WORDS: [&str; 7] = [
    "end of life",
    "end-of-life",
    "retired",
    "deprecated",
    "no longer available",
    "decommission",
    "has been removed",
];
const MISSING_WORDS: [&str; 6] = [
    "not found for account",
    "model_not_found",
    "unknown model",
    "does not exist",
    "model not found",
    "no such model",
];
const SHAPE_WORDS: [&str; 4] = [
    "bad input",
    "required properties",
    "required property",
    "unevaluated properties",
];
const MONEY_WORDS: [&str; 6] = [
    "insufficient",
    "quota",
    "billing",
    "credit",
    "requires purchase",
    "api budget",
];

/// Class a response. `status` is `None` when nothing answered.
pub fn classify(status: Option<u16>, body: &str) -> Class {
    let Some(status) = status else {
        return Class::Network;
    };
    if (200..300).contains(&status) {
        return Class::Ok;
    }
    let b = body.to_ascii_lowercase();
    if status == 410 || GONE_WORDS.iter().any(|w| b.contains(w)) {
        return Class::Gone;
    }
    if status == 404 || MISSING_WORDS.iter().any(|w| b.contains(w)) {
        return Class::NotFound;
    }
    if status == 402 || MONEY_WORDS.iter().any(|w| b.contains(w)) {
        return Class::NoCredits;
    }
    if (status == 400 || status == 422) && SHAPE_WORDS.iter().any(|w| b.contains(w)) {
        return Class::Reachable;
    }
    match status {
        429 => Class::RateLimited,
        401 | 403 => Class::Auth,
        _ => Class::Other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Chat,
    Embedding,
}

/// A provider from a `[providers.NAME]` section.
#[derive(Debug, Clone)]
pub struct Provider {
    pub name: String,
    pub base_url: String,
    pub key_env: String,
}

/// Where a model is declared in the templates file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A fallback-chain entry of this category.
    Chain(String),
    /// A model listed under its provider.
    Listing,
}

/// One declaration of a model, with the line it sits on (0-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    pub line: usize,
    pub place: Place,
    pub provider: String,
    pub model: String,
}

/// Categories whose models are not chat or embedding models; they are not tested this way.
const MEDIA: [&str; 11] = [
    "image_generation",
    "image_understanding",
    "graphic_design",
    "video_generation",
    "video_understanding",
    "speech_to_text",
    "text_to_speech",
    "music_generation",
    "audio_generation",
    "reranking",
    "document_ai",
];

fn is_embedding_name(model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    m.contains("embed") || m.contains("bge-") || m.contains("retriev")
}

impl Declared {
    /// How the model is tested; `None` when it is not something a chat or embedding call can test.
    pub fn kind(&self) -> Option<Kind> {
        match &self.place {
            Place::Chain(c) if c == "embeddings" => Some(Kind::Embedding),
            Place::Chain(c) if MEDIA.contains(&c.as_str()) => None,
            Place::Chain(_) => Some(Kind::Chat),
            Place::Listing if is_embedding_name(&self.model) => Some(Kind::Embedding),
            Place::Listing => None,
        }
    }
}

/// The value of `key = "..."` inside one line, when `key` is a whole word.
fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key} = \"");
    let mut from = 0;
    while let Some(i) = line[from..].find(&needle) {
        let at = from + i;
        let before = line[..at].chars().next_back();
        if before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_')) {
            let rest = &line[at + needle.len()..];
            return rest.find('"').map(|e| &rest[..e]);
        }
        from = at + needle.len();
    }
    None
}

/// Every model the templates declare, found line by line so the file's own layout is untouched.
pub fn parse_declared(text: &str) -> Vec<Declared> {
    let mut out = Vec::new();
    let mut section = String::new();
    for (line_no, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && !t.starts_with("[[") && t.ends_with(']') {
            section = t[1..t.len() - 1].to_string();
            continue;
        }
        if !t.starts_with('{') {
            continue;
        }
        if let Some(cat) = section.strip_prefix("categories.") {
            if let (Some(p), Some(m)) = (quoted(t, "provider"), quoted(t, "model")) {
                out.push(Declared {
                    line: line_no,
                    place: Place::Chain(cat.to_string()),
                    provider: p.to_string(),
                    model: m.to_string(),
                });
            }
        } else if let Some(prov) = section.strip_prefix("providers.") {
            if let Some(id) = quoted(t, "id") {
                out.push(Declared {
                    line: line_no,
                    place: Place::Listing,
                    provider: prov.to_string(),
                    model: id.to_string(),
                });
            }
        }
    }
    out
}

/// The providers with an address and a key variable that can be called the OpenAI way.
pub fn parse_providers(text: &str) -> HashMap<String, Provider> {
    let mut out = HashMap::new();
    let Ok(v) = text.parse::<toml::Table>() else {
        return out;
    };
    if let Some(toml::Value::Table(ps)) = v.get("providers") {
        for (name, p) in ps {
            let base = p.get("base_url").and_then(|b| b.as_str()).unwrap_or("");
            let key = p.get("api_key_env").and_then(|b| b.as_str()).unwrap_or("");
            if !base.is_empty() && !key.is_empty() {
                out.insert(
                    name.clone(),
                    Provider {
                        name: name.clone(),
                        base_url: base.trim_end_matches('/').to_string(),
                        key_env: key.to_string(),
                    },
                );
            }
        }
    }
    out
}

/// The provider's address with each `{name}` filled from the environment variable
/// `<PROVIDER>_<NAME>` (so `{account_id}` of `cloudflare` comes from `CLOUDFLARE_ACCOUNT_ID`).
/// `Err` names the variable that is missing.
pub fn resolve_base(p: &Provider, env: &HashMap<String, String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = p.base_url.as_str();
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else { break };
        let name = &rest[open + 1..open + close];
        let var = format!("{}_{}", p.name.to_ascii_uppercase(), name.to_ascii_uppercase());
        let val = env.get(&var).filter(|v| !v.is_empty()).ok_or(var)?;
        out.push_str(&rest[..open]);
        out.push_str(val);
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// A named job and the models that may serve it, most preferred first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub models: Vec<(String, String)>,
}

/// Extra providers and roles from the operator's own watch file: the models Model Watch cannot
/// learn from the engine's templates (a local gateway, a plugin's pinned readers).
pub fn parse_extra(text: &str) -> (HashMap<String, Provider>, Vec<Role>) {
    let mut providers = HashMap::new();
    let mut roles = Vec::new();
    let Ok(v) = text.parse::<toml::Table>() else {
        return (providers, roles);
    };
    if let Some(toml::Value::Table(ps)) = v.get("providers") {
        for (name, p) in ps {
            let base = p.get("base_url").and_then(|b| b.as_str()).unwrap_or("");
            let key = p.get("api_key_env").and_then(|b| b.as_str()).unwrap_or("");
            if !base.is_empty() {
                providers.insert(
                    name.clone(),
                    Provider {
                        name: name.clone(),
                        base_url: base.trim_end_matches('/').to_string(),
                        key_env: key.to_string(),
                    },
                );
            }
        }
    }
    if let Some(toml::Value::Table(rs)) = v.get("roles") {
        for (name, r) in rs {
            let models = r
                .get("models")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|m| {
                            Some((m.get("provider")?.as_str()?.to_string(), m.get("model")?.as_str()?.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            roles.push(Role { name: name.clone(), models });
        }
    }
    (providers, roles)
}

/// The chat test calls the extra roles need.
pub fn role_targets(roles: &[Role]) -> Vec<Target> {
    let set: BTreeSet<Target> = roles
        .iter()
        .flat_map(|r| r.models.iter().map(|(p, m)| (p.clone(), m.clone(), Kind::Chat)))
        .collect();
    set.into_iter().collect()
}

/// One test call's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub class: Class,
    pub status: Option<u16>,
    /// The first part of what the provider said; never a key.
    pub detail: String,
    /// The vector length an embedding model returned.
    pub dims: Option<usize>,
}

impl Verdict {
    fn unprobed(why: &str) -> Self {
        Verdict {
            class: Class::Unprobed,
            status: None,
            detail: why.to_string(),
            dims: None,
        }
    }
}

fn clip(s: &str) -> String {
    s.chars().take(160).collect()
}

/// Test one model the way it is used.
pub async fn probe(
    client: &reqwest::Client,
    base: &str,
    key: &str,
    model: &str,
    kind: Kind,
) -> Verdict {
    let (path, mut body) = match kind {
        Kind::Chat => (
            "chat/completions",
            serde_json::json!({"model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1}),
        ),
        Kind::Embedding => (
            "embeddings",
            serde_json::json!({"model": model, "input": ["ping"], "encoding_format": "float"}),
        ),
    };
    let url = format!("{base}/{path}");
    let mut retried = false;
    loop {
        let mut req = client.post(&url).json(&body);
        if !key.is_empty() {
            req = req.bearer_auth(key);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return Verdict {
                    class: Class::Network,
                    status: None,
                    detail: clip(&e.to_string()),
                    dims: None,
                }
            }
        };
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        // Asymmetric embedding models refuse a request that does not say query or passage.
        if kind == Kind::Embedding && status == 400 && !retried && text.contains("input_type") {
            body["input_type"] = serde_json::json!("query");
            retried = true;
            continue;
        }
        let class = classify(Some(status), &text);
        let dims = (class == Class::Ok && kind == Kind::Embedding)
            .then(|| {
                serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| v["data"][0]["embedding"].as_array().map(|a| a.len()))
            })
            .flatten();
        return Verdict {
            class,
            status: Some(status),
            detail: if class == Class::Ok { String::new() } else { clip(&text) },
            dims,
        };
    }
}

/// A distinct thing to test.
pub type Target = (String, String, Kind);

/// Test every target, a few at a time, until the budget is spent; what is left is `Unprobed`.
pub async fn run_probes(
    targets: Vec<Target>,
    providers: &HashMap<String, Provider>,
    env: &HashMap<String, String>,
    workers: usize,
    budget: Duration,
    timeout: Duration,
) -> BTreeMap<(String, String), Verdict> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .expect("http client");
    let sem = Arc::new(tokio::sync::Semaphore::new(workers.max(1)));
    let started = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    let mut out = BTreeMap::new();
    for (provider, model, kind) in targets {
        let id = (provider.clone(), model.clone());
        let Some(p) = providers.get(&provider) else {
            out.insert(id, Verdict::unprobed("provider has no usable address"));
            continue;
        };
        let key = env.get(&p.key_env).cloned().unwrap_or_default();
        if key.is_empty() {
            out.insert(id, Verdict::unprobed(&format!("no {} set", p.key_env)));
            continue;
        }
        let base = match resolve_base(p, env) {
            Ok(b) => b,
            Err(var) => {
                out.insert(id, Verdict::unprobed(&format!("no {var} set")));
                continue;
            }
        };
        let (client, sem) = (client.clone(), sem.clone());
        set.spawn(async move {
            let permit = sem.acquire_owned().await.expect("semaphore");
            if started.elapsed() > budget {
                return (id, Verdict::unprobed("out of time"));
            }
            let v = probe(&client, &base, &key, &model, kind).await;
            drop(permit);
            (id, v)
        });
    }
    while let Some(done) = set.join_next().await {
        if let Ok((id, v)) = done {
            out.insert(id, v);
        }
    }
    out
}

/// A model that stopped being the first choice of a category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Switch {
    pub category: String,
    pub from: String,
    pub to: String,
}

/// The first working model of an extra role changed (or none is left: `to` is `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoleSwitch {
    pub role: String,
    pub from: Option<String>,
    pub to: Option<String>,
    /// What was seen of the model that stopped being first.
    pub why: String,
}

/// What to change.
#[derive(Debug, Default, Serialize)]
pub struct Plan {
    /// Lines to delete.
    pub prune_lines: BTreeSet<usize>,
    /// `provider/model` removed, once each.
    pub pruned: Vec<String>,
    pub switches: Vec<Switch>,
    /// Categories with no working model left (nothing is removed from them).
    pub dead_chains: Vec<String>,
    /// Providers where nearly everything looks dead: the address or key scope is wrong, not the models.
    pub suspect_providers: Vec<String>,
    /// Roles from the extra file whose first working model changed.
    pub role_switches: Vec<RoleSwitch>,
    /// Working embedding models found by asking the provider what it has; put first in the chain.
    pub discovered: Vec<String>,
}

type Verdicts = BTreeMap<(String, String), Verdict>;

fn dead(v: &Verdicts, provider: &str, model: &str, suspect: &BTreeSet<String>) -> bool {
    !suspect.contains(provider)
        && v.get(&(provider.to_string(), model.to_string()))
            .is_some_and(|x| x.class.is_dead())
}

/// `provider/model`, without repeating the provider when the model id already starts with it
/// (NVIDIA ids are `nvidia/...`).
fn label(provider: &str, model: &str) -> String {
    if model.starts_with(&format!("{provider}/")) {
        model.to_string()
    } else {
        format!("{provider}/{model}")
    }
}

/// Decide what to remove. Never empties a chain.
pub fn plan(declared: &[Declared], verdicts: &Verdicts) -> Plan {
    let mut plan = Plan::default();
    // A provider where 90% or more of at least five models look dead is broken as a whole.
    let mut per: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for ((p, _), v) in verdicts {
        if v.class == Class::Unprobed {
            continue;
        }
        let e = per.entry(p.as_str()).or_default();
        e.0 += 1;
        if v.class.is_dead() {
            e.1 += 1;
        }
    }
    let suspect: BTreeSet<String> = per
        .iter()
        .filter(|(_, (n, d))| *n >= 5 && *d * 10 >= *n * 9)
        .map(|(p, _)| p.to_string())
        .collect();
    plan.suspect_providers = suspect.iter().cloned().collect();

    let mut chains: BTreeMap<&str, Vec<&Declared>> = BTreeMap::new();
    for d in declared {
        match &d.place {
            Place::Chain(c) => chains.entry(c.as_str()).or_default().push(d),
            Place::Listing => {
                if dead(verdicts, &d.provider, &d.model, &suspect) {
                    plan.prune_lines.insert(d.line);
                    let name = label(&d.provider, &d.model);
                    if !plan.pruned.contains(&name) {
                        plan.pruned.push(name);
                    }
                }
            }
        }
    }
    for (cat, entries) in chains {
        let alive: Vec<&&Declared> = entries
            .iter()
            .filter(|d| !dead(verdicts, &d.provider, &d.model, &suspect))
            .collect();
        if alive.is_empty() {
            plan.dead_chains.push(cat.to_string());
            continue;
        }
        let first = entries[0];
        if dead(verdicts, &first.provider, &first.model, &suspect) {
            plan.switches.push(Switch {
                category: cat.to_string(),
                from: label(&first.provider, &first.model),
                to: label(&alive[0].provider, &alive[0].model),
            });
        }
        for d in entries {
            if dead(verdicts, &d.provider, &d.model, &suspect) {
                plan.prune_lines.insert(d.line);
                let name = label(&d.provider, &d.model);
                if !plan.pruned.contains(&name) {
                    plan.pruned.push(name);
                }
            }
        }
    }
    plan
}

/// The file without the pruned lines; every other byte is untouched.
pub fn apply(text: &str, prune: &BTreeSet<usize>) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if !prune.contains(&i) {
            out.push_str(line);
        }
    }
    out
}

/// The registry other programs read: per category the ordered models and the first one to use.
/// It carries the name of the key variable, never a key.
pub fn registry(
    declared: &[Declared],
    providers: &HashMap<String, Provider>,
    verdicts: &Verdicts,
    plan: &Plan,
    now_unix: u64,
) -> serde_json::Value {
    let mut roles: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    let mut resolved = serde_json::Map::new();
    for d in declared {
        let Place::Chain(cat) = &d.place else { continue };
        if plan.prune_lines.contains(&d.line) {
            continue;
        }
        let p = providers.get(&d.provider);
        let class = verdicts
            .get(&(d.provider.clone(), d.model.clone()))
            .map(|v| v.class)
            .unwrap_or(Class::Unprobed);
        let entry = serde_json::json!({
            "provider": d.provider,
            "model": d.model,
            "base_url": p.map(|p| p.base_url.as_str()),
            "key_env": p.map(|p| p.key_env.as_str()),
            "status": class,
        });
        if !resolved.contains_key(cat) && !class.is_dead() && class != Class::Auth {
            resolved.insert(cat.clone(), entry.clone());
        }
        roles.entry(cat.clone()).or_default().push(entry);
    }
    // Every model of a role that still counts, in order: a consumer that wants a fallback chain reads this.
    let usable: serde_json::Map<String, serde_json::Value> = roles
        .iter()
        .map(|(role, entries)| {
            let names: Vec<_> = entries
                .iter()
                .filter(|e| e["status"] != serde_json::json!(Class::Gone) && e["status"] != serde_json::json!(Class::NotFound))
                .filter_map(|e| e["model"].as_str().map(String::from))
                .collect();
            (role.clone(), serde_json::json!(names))
        })
        .collect();
    serde_json::json!({"generated_at": now_unix, "roles": roles, "resolved": resolved, "usable": usable})
}

/// Whether a model counts against its role: permanent failures at once, anything else that keeps
/// failing (a gateway answering 502) only after two runs in a row, so a blip changes nothing.
fn failing(c: Class) -> bool {
    !matches!(c, Class::Ok | Class::Reachable | Class::RateLimited | Class::Unprobed)
}

/// Add the extra roles to `reg`, carrying each model's failure streak over from `previous`, and
/// report the roles whose first working model changed since then.
pub fn extend_registry(
    reg: &mut serde_json::Value,
    roles: &[Role],
    providers: &HashMap<String, Provider>,
    verdicts: &Verdicts,
    previous: Option<&serde_json::Value>,
) -> Vec<RoleSwitch> {
    let mut switches = Vec::new();
    for role in roles {
        let mut entries = Vec::new();
        let mut usable_names: Vec<String> = Vec::new();
        let mut first: Option<serde_json::Value> = None;
        let mut why_not = Vec::new();
        for (prov, model) in &role.models {
            let v = verdicts.get(&(prov.clone(), model.clone()));
            let class = v.map(|v| v.class).unwrap_or(Class::Unprobed);
            let before = previous
                .and_then(|p| p["roles"][&role.name].as_array())
                .and_then(|a| a.iter().find(|e| e["provider"] == prov.as_str() && e["model"] == model.as_str()))
                .and_then(|e| e["streak"].as_u64())
                .unwrap_or(0);
            let streak = if failing(class) { before + 1 } else { 0 };
            let out = class.is_dead() || streak >= 2;
            let p = providers.get(prov);
            let entry = serde_json::json!({
                "provider": prov, "model": model,
                "base_url": p.map(|p| p.base_url.as_str()), "key_env": p.map(|p| p.key_env.as_str()),
                "status": class, "streak": streak,
            });
            if out {
                let name = format!("{class:?}").to_lowercase();
                let what = match v.and_then(|v| v.status) {
                    Some(s) => format!("{name}, HTTP {s}"),
                    None => name,
                };
                why_not.push(format!("{model}: {what}"));
            } else {
                usable_names.push(model.clone());
                if first.is_none() {
                    first = Some(entry.clone());
                }
            }
            entries.push(entry);
        }
        let was = previous.and_then(|p| p["resolved"][&role.name]["model"].as_str()).map(String::from);
        let now = first.as_ref().and_then(|f| f["model"].as_str()).map(String::from);
        if let Some(f) = first {
            reg["resolved"][&role.name] = f;
        } else if let Some(r) = reg["resolved"].as_object_mut() {
            r.remove(&role.name);
        }
        reg["roles"][&role.name] = serde_json::Value::Array(entries);
        reg["usable"][&role.name] = serde_json::json!(usable_names);
        if was != now && (was.is_some() || now.is_none()) {
            switches.push(RoleSwitch { role: role.name.clone(), from: was, to: now, why: why_not.first().cloned().unwrap_or_else(|| "no longer usable".into()) });
        }
    }
    switches
}

/// What to tell the operator, in plain words; `None` when nothing changed or is wrong.
pub fn notification(plan: &Plan) -> Option<String> {
    let mut lines = Vec::new();
    if !plan.pruned.is_empty() {
        lines.push(format!(
            "{} model(s) stopped working for good and were dropped from the fallback lists: {}.",
            plan.pruned.len(),
            plan.pruned.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    for s in &plan.switches {
        lines.push(format!("\"{}\" now starts with {} instead of {}.", s.category, s.to, s.from));
        if s.category == "embeddings" {
            lines.push(
                "The embedding model changed. Anything stored with the old one must be recomputed before searching \
                 it is accurate again (nothing needs doing while no vectors are stored)."
                    .to_string(),
            );
        }
    }
    for s in &plan.role_switches {
        match (&s.from, &s.to) {
            (Some(f), Some(t)) => lines.push(format!("The \"{}\" job now uses {t} instead of {f} ({}).", s.role, s.why)),
            (_, None) => lines.push(format!("NO working model is left for the \"{}\" job ({}).", s.role, s.why)),
            (None, Some(t)) => lines.push(format!("The \"{}\" job now uses {t}.", s.role)),
        }
    }
    if !plan.discovered.is_empty() {
        lines.push(format!(
            "Found {} working embedding model(s) and put them first: {}.",
            plan.discovered.len(),
            plan.discovered.join(", ")
        ));
    }
    if !plan.dead_chains.is_empty() {
        lines.push(format!(
            "NO working model is left for: {}. Nothing was removed there.",
            plan.dead_chains.join(", ")
        ));
    }
    if !plan.suspect_providers.is_empty() {
        lines.push(format!(
            "Almost every model of {} looks dead, which points at its address or key rather than the models; \
             nothing of it was removed.",
            plan.suspect_providers.join(", ")
        ));
    }
    if lines.is_empty() {
        None
    } else {
        Some(format!("Model Watch: {}", lines.join(" ")))
    }
}

/// Send a message through the WhatsApp gateway to each recipient; returns how many took it.
pub async fn notify(gateway: &str, to: &[String], text: &str) -> usize {
    let client = reqwest::Client::new();
    let mut sent = 0;
    for number in to {
        let r = client
            .post(format!("{}/notify", gateway.trim_end_matches('/')))
            .json(&serde_json::json!({"to": number, "text": text}))
            .timeout(Duration::from_secs(20))
            .send()
            .await;
        if r.is_ok_and(|r| r.status().is_success()) {
            sent += 1;
        }
    }
    sent
}

/// A working model found by asking the provider what it offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub provider: String,
    pub model: String,
    pub dims: Option<usize>,
}

impl Found {
    pub fn label(&self) -> String {
        label(&self.provider, &self.model)
    }
}

/// For each provider in the embeddings chain that has no working model left, list what the
/// provider offers, test the embedding-like models not yet declared, and return the ones that
/// work, newest name first. A provider that still has a working model is left alone.
pub async fn discover_embeddings(
    declared: &[Declared],
    providers: &HashMap<String, Provider>,
    env: &HashMap<String, String>,
    verdicts: &Verdicts,
    plan: &Plan,
    timeout: Duration,
    max_tries: usize,
) -> Vec<Found> {
    let client = reqwest::Client::builder().timeout(timeout).build().expect("http client");
    let mut names: Vec<&str> = declared
        .iter()
        .filter(|d| d.place == Place::Chain("embeddings".into()))
        .map(|d| d.provider.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut found = Vec::new();
    for name in names {
        let Some(p) = providers.get(name) else { continue };
        let has_working = declared.iter().any(|d| {
            d.provider == name
                && d.place == Place::Chain("embeddings".into())
                && !plan.prune_lines.contains(&d.line)
                && verdicts.get(&(d.provider.clone(), d.model.clone())).is_some_and(|v| v.class == Class::Ok)
        });
        let (Ok(base), Some(key)) = (resolve_base(p, env), env.get(&p.key_env).filter(|k| !k.is_empty())) else {
            continue;
        };
        if has_working {
            continue;
        }
        let Ok(resp) = client.get(format!("{base}/models")).bearer_auth(key).send().await else {
            continue;
        };
        let Ok(list) = resp.json::<serde_json::Value>().await else { continue };
        let known: BTreeSet<&str> = declared.iter().filter(|d| d.provider == name).map(|d| d.model.as_str()).collect();
        let mut ids: Vec<String> = list["data"]
            .as_array()
            .map(|a| a.iter().filter_map(|m| m["id"].as_str().map(String::from)).collect())
            .unwrap_or_default();
        ids.retain(|id| is_embedding_name(id) && !known.contains(id.as_str()));
        ids.sort_unstable_by(|a, b| b.cmp(a));
        for id in ids.into_iter().take(max_tries) {
            let v = probe(&client, &base, key, &id, Kind::Embedding).await;
            if v.class == Class::Ok {
                found.push(Found { provider: name.to_string(), model: id, dims: v.dims });
            }
        }
    }
    // Smaller vectors first: cheaper to store and the nearest to what is usually already stored;
    // among equals the newest name.
    found.sort_by(|a, b| a.dims.cmp(&b.dims).then_with(|| b.model.cmp(&a.model)));
    found
}

/// Put `found` models first in the embeddings chain, in the file's own format.
pub fn add_embedding_heads(text: &str, found: &[Found], providers: &HashMap<String, Provider>) -> String {
    if found.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 160 * found.len());
    let (mut in_section, mut done) = (false, false);
    for line in text.split_inclusive('\n') {
        out.push_str(line);
        let t = line.trim();
        if t.starts_with('[') {
            in_section = t == "[categories.embeddings]";
        } else if in_section && !done && t.starts_with("fallback_chain") && t.ends_with('[') {
            for f in found {
                let key = providers.get(&f.provider).map(|p| p.key_env.as_str()).unwrap_or("");
                out.push_str(&format!(
                    "    {{ provider = \"{}\", model = \"{}\", api_key_env = \"{}\", tier = \"free\" }},\n",
                    f.provider, f.model, key
                ));
            }
            done = true;
        }
    }
    out
}

/// The distinct things to test.
pub fn targets(declared: &[Declared]) -> Vec<Target> {
    let set: BTreeSet<Target> = declared
        .iter()
        .filter_map(|d| d.kind().map(|k| (d.provider.clone(), d.model.clone(), k)))
        .collect();
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"# templates
[providers.nvidia]
name = "NVIDIA"
base_url = "https://integrate.api.nvidia.com/v1"
api_key_env = "NVIDIA_API_KEY"
models = [
    { id = "nvidia/old-embed", name = "x", tier = "free" },
    { id = "nvidia/live-chat", name = "y", tier = "free" },
]

[providers.cloudflare]
base_url = "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1"
api_key_env = "CLOUDFLARE_API_KEY"

[categories.coding]
fallback_chain = [
    { provider = "nvidia", model = "nvidia/dead-chat", api_key_env = "NVIDIA_API_KEY" },
    { provider = "nvidia", model = "nvidia/live-chat", api_key_env = "NVIDIA_API_KEY" },
]

[categories.embeddings]
fallback_chain = [
    { provider = "nvidia", model = "nvidia/old-embed", api_key_env = "NVIDIA_API_KEY" },
]

[categories.image_generation]
fallback_chain = [
    { provider = "nvidia", model = "nvidia/some-image", api_key_env = "NVIDIA_API_KEY" },
]
"#;

    fn v(class: Class) -> Verdict {
        Verdict { class, status: None, detail: String::new(), dims: None }
    }

    #[test]
    fn the_real_retirement_notice_is_gone_and_other_failures_keep_their_meaning() {
        let body = r#"{"detail":"The model 'nvidia/nemotron-3-embed-1b' has reached its end of life on 2026-11-23 and is no longer available."}"#;
        assert_eq!(classify(Some(410), body), Class::Gone);
        assert_eq!(classify(Some(404), "Function 'x': Not found for account"), Class::NotFound);
        assert_eq!(classify(Some(402), "You need a subscription"), Class::NoCredits);
        assert_eq!(classify(Some(429), "slow down"), Class::RateLimited);
        assert_eq!(classify(Some(401), "bad key"), Class::Auth);
        assert_eq!(classify(Some(500), "oops"), Class::Other);
        assert_eq!(classify(Some(200), ""), Class::Ok);
        assert_eq!(classify(None, ""), Class::Network);
        // a 400 that says the model is retired is still gone
        assert_eq!(classify(Some(400), "model deprecated"), Class::Gone);
        assert!(Class::Gone.is_dead() && Class::NotFound.is_dead());
        assert!(!Class::RateLimited.is_dead() && !Class::NoCredits.is_dead() && !Class::Auth.is_dead());
    }

    #[test]
    fn declarations_are_found_with_their_lines_and_kinds() {
        let d = parse_declared(SAMPLE);
        let chain: Vec<_> = d.iter().filter(|x| matches!(x.place, Place::Chain(_))).collect();
        assert_eq!(chain.len(), 4);
        assert_eq!(d.iter().filter(|x| x.place == Place::Listing).count(), 2);
        let image = d.iter().find(|x| x.model == "nvidia/some-image").unwrap();
        assert_eq!(image.kind(), None, "media models are not tested as chat");
        let emb = d.iter().find(|x| x.line == 22).unwrap();
        assert_eq!(emb.kind(), Some(Kind::Embedding));
        assert!(SAMPLE.lines().nth(emb.line).unwrap().trim_start().starts_with("{ provider"));
    }

    #[test]
    fn a_templated_address_is_filled_from_the_environment_or_reported_missing() {
        let p = parse_providers(SAMPLE);
        assert_eq!(p["nvidia"].key_env, "NVIDIA_API_KEY");
        let env: HashMap<String, String> = [("CLOUDFLARE_ACCOUNT_ID".to_string(), "abc123".to_string())].into();
        assert_eq!(
            resolve_base(&p["cloudflare"], &env).unwrap(),
            "https://api.cloudflare.com/client/v4/accounts/abc123/ai/v1"
        );
        assert_eq!(resolve_base(&p["cloudflare"], &HashMap::new()), Err("CLOUDFLARE_ACCOUNT_ID".to_string()));
        assert_eq!(resolve_base(&p["nvidia"], &HashMap::new()).unwrap(), "https://integrate.api.nvidia.com/v1");
    }

    fn verdicts(pairs: &[(&str, Class)]) -> Verdicts {
        pairs.iter().map(|(m, c)| (("nvidia".to_string(), m.to_string()), v(*c))).collect()
    }

    #[test]
    fn a_dead_first_choice_is_dropped_and_the_switch_is_reported() {
        let d = parse_declared(SAMPLE);
        let vs = verdicts(&[("nvidia/dead-chat", Class::Gone), ("nvidia/live-chat", Class::Ok), ("nvidia/old-embed", Class::Ok)]);
        let p = plan(&d, &vs);
        assert_eq!(p.pruned, vec!["nvidia/dead-chat".to_string()]);
        assert_eq!(
            p.switches,
            vec![Switch { category: "coding".into(), from: "nvidia/dead-chat".into(), to: "nvidia/live-chat".into() }]
        );
        let out = apply(SAMPLE, &p.prune_lines);
        assert!(!out.contains("dead-chat") && out.contains("live-chat") && out.contains("old-embed"));
        assert_eq!(out.lines().count(), SAMPLE.lines().count() - 1);
    }

    #[test]
    fn a_retired_embedding_model_is_dropped_everywhere_it_is_declared_when_another_remains() {
        let mut text = SAMPLE.replace(
            "    { provider = \"nvidia\", model = \"nvidia/old-embed\", api_key_env = \"NVIDIA_API_KEY\" },\n]\n\n[categories.image",
            "    { provider = \"nvidia\", model = \"nvidia/old-embed\", api_key_env = \"NVIDIA_API_KEY\" },\n    { provider = \"nvidia\", model = \"nvidia/new-embed\", api_key_env = \"NVIDIA_API_KEY\" },\n]\n\n[categories.image",
        );
        text.push('\n');
        let d = parse_declared(&text);
        let vs = verdicts(&[("nvidia/old-embed", Class::Gone), ("nvidia/new-embed", Class::Ok), ("nvidia/dead-chat", Class::Ok), ("nvidia/live-chat", Class::Ok)]);
        let p = plan(&d, &vs);
        let out = apply(&text, &p.prune_lines);
        assert!(!out.contains("old-embed"), "gone from the chain and the provider listing");
        assert!(out.contains("new-embed"));
        let msg = notification(&p).unwrap();
        assert!(msg.contains("\"embeddings\" now starts with nvidia/new-embed") && msg.contains("recomputed"), "{msg}");
    }

    #[test]
    fn a_chain_is_never_emptied_and_the_operator_is_told() {
        let d = parse_declared(SAMPLE);
        let vs = verdicts(&[("nvidia/dead-chat", Class::Gone), ("nvidia/live-chat", Class::NotFound), ("nvidia/old-embed", Class::Ok)]);
        let p = plan(&d, &vs);
        assert_eq!(p.dead_chains, vec!["coding".to_string()]);
        assert!(!p.prune_lines.iter().any(|l| d.iter().any(|x| x.line == *l && x.place == Place::Chain("coding".into()))));
        assert!(notification(&p).unwrap().contains("NO working model is left for: coding"));
    }

    #[test]
    fn temporary_failures_never_remove_anything() {
        let d = parse_declared(SAMPLE);
        for c in [Class::RateLimited, Class::NoCredits, Class::Auth, Class::Network, Class::Other, Class::Unprobed] {
            let vs = verdicts(&[("nvidia/dead-chat", c), ("nvidia/live-chat", c), ("nvidia/old-embed", c)]);
            let p = plan(&d, &vs);
            assert!(p.prune_lines.is_empty(), "{c:?}");
            assert!(notification(&p).is_none());
        }
    }

    #[test]
    fn a_provider_that_looks_dead_as_a_whole_is_suspect_and_nothing_of_it_is_removed() {
        let d = parse_declared(SAMPLE);
        let mut vs = verdicts(&[("nvidia/dead-chat", Class::NotFound), ("nvidia/live-chat", Class::NotFound), ("nvidia/old-embed", Class::NotFound)]);
        for i in 0..4 {
            vs.insert(("nvidia".into(), format!("nvidia/x{i}")), v(Class::NotFound));
        }
        let p = plan(&d, &vs);
        assert_eq!(p.suspect_providers, vec!["nvidia".to_string()]);
        assert!(p.prune_lines.is_empty());
        assert!(notification(&p).unwrap().contains("points at its address or key"));
    }

    #[test]
    fn the_registry_names_keys_by_variable_and_resolves_the_first_usable_model() {
        let d = parse_declared(SAMPLE);
        let vs = verdicts(&[("nvidia/dead-chat", Class::Gone), ("nvidia/live-chat", Class::Ok), ("nvidia/old-embed", Class::Ok)]);
        let p = plan(&d, &vs);
        let r = registry(&d, &parse_providers(SAMPLE), &vs, &p, 7);
        assert_eq!(r["resolved"]["coding"]["model"], "nvidia/live-chat");
        assert_eq!(r["resolved"]["coding"]["key_env"], "NVIDIA_API_KEY");
        assert_eq!(r["roles"]["coding"].as_array().unwrap().len(), 1, "the dropped model is not listed");
        assert!(!r.to_string().to_lowercase().contains("bearer"));
    }

    #[test]
    fn apply_with_nothing_to_prune_returns_the_file_unchanged() {
        assert_eq!(apply(SAMPLE, &BTreeSet::new()), SAMPLE);
        assert_eq!(apply("a\nb", &[1usize].into_iter().collect()), "a\n");
    }

    #[test]
    fn a_model_that_complains_about_the_request_shape_is_alive_but_a_retired_one_never_is() {
        let cf = "{\"errors\":[{\"message\":\"AiError: Bad input: Error: required properties at '/' are 'prompt'\"}]}";
        assert_eq!(classify(Some(400), cf), Class::Reachable);
        assert_eq!(classify(Some(400), "Additional or unevaluated properties '/messages' at '/' not allowed"), Class::Reachable);
        let gone = "{\"errors\":[{\"message\":\"AiError: Model has been deprecated: @cf/x (Bad input)\"}]}";
        assert_eq!(classify(Some(400), gone), Class::Gone, "a retirement notice wins over the shape words");
        assert_eq!(classify(Some(500), cf), Class::Other, "only a 400/422 is a shape complaint");
        assert!(!Class::Reachable.is_dead());
    }

    const EXTRA: &str = r#"
[providers.gw]
base_url = "http://127.0.0.1:3001/v1/"
api_key_env = "GW_KEY"

[roles.reader]
models = [
    { provider = "gw", model = "flaky" },
    { provider = "gw", model = "good" },
]
"#;

    #[test]
    fn the_extra_file_declares_providers_and_ordered_roles() {
        let (ps, roles) = parse_extra(EXTRA);
        assert_eq!(ps["gw"].base_url, "http://127.0.0.1:3001/v1");
        assert_eq!(roles, vec![Role { name: "reader".into(), models: vec![("gw".into(), "flaky".into()), ("gw".into(), "good".into())] }]);
        assert_eq!(role_targets(&roles).len(), 2);
        assert_eq!(parse_extra("not toml ][").1, vec![]);
    }

    fn run_roles(verdict: &[(&str, Class)], previous: Option<&serde_json::Value>) -> (serde_json::Value, Vec<RoleSwitch>) {
        let (ps, roles) = parse_extra(EXTRA);
        let vs: Verdicts = verdict.iter().map(|(m, c)| (("gw".to_string(), m.to_string()), v(*c))).collect();
        let mut reg = serde_json::json!({"roles": {}, "resolved": {}, "usable": {}});
        let sw = extend_registry(&mut reg, &roles, &ps, &vs, previous);
        (reg, sw)
    }

    #[test]
    fn a_blip_changes_nothing_but_two_failures_in_a_row_switch_the_role_and_say_why() {
        let (r1, s1) = run_roles(&[("flaky", Class::Ok), ("good", Class::Ok)], None);
        assert_eq!(r1["resolved"]["reader"]["model"], "flaky");
        assert_eq!(r1["usable"]["reader"], serde_json::json!(["flaky", "good"]));
        assert!(s1.is_empty(), "the first ever run announces nothing");
        let (r2, s2) = run_roles(&[("flaky", Class::Other), ("good", Class::Ok)], Some(&r1));
        assert_eq!(r2["resolved"]["reader"]["model"], "flaky", "one failure is a blip");
        assert!(s2.is_empty());
        let (r3, s3) = run_roles(&[("flaky", Class::Other), ("good", Class::Ok)], Some(&r2));
        assert_eq!(r3["resolved"]["reader"]["model"], "good");
        assert_eq!(r3["usable"]["reader"], serde_json::json!(["good"]), "a model that failed twice is not offered");
        assert_eq!(s3, vec![RoleSwitch { role: "reader".into(), from: Some("flaky".into()), to: Some("good".into()), why: "flaky: other".into() }]);
        let (r4, s4) = run_roles(&[("flaky", Class::Ok), ("good", Class::Ok)], Some(&r3));
        assert_eq!(r4["resolved"]["reader"]["model"], "flaky", "it comes back as soon as it works");
        assert_eq!(s4.len(), 1);
    }

    #[test]
    fn a_permanent_failure_switches_at_once_and_losing_every_model_is_loud() {
        let (r1, _) = run_roles(&[("flaky", Class::Ok), ("good", Class::Ok)], None);
        let (r2, s2) = run_roles(&[("flaky", Class::Gone), ("good", Class::Ok)], Some(&r1));
        assert_eq!(r2["resolved"]["reader"]["model"], "good");
        assert_eq!(s2.len(), 1);
        let (r3, s3) = run_roles(&[("flaky", Class::Gone), ("good", Class::NotFound)], Some(&r2));
        assert!(r3["resolved"].get("reader").is_none());
        assert_eq!(s3[0].to, None);
        let plan = Plan { role_switches: s3, ..Plan::default() };
        let msg = notification(&plan).unwrap();
        assert!(msg.contains("NO working model is left for the \"reader\" job"), "{msg}");
        let plan = Plan { role_switches: s2_for_message(), ..Plan::default() };
        assert!(notification(&plan).unwrap().contains("The \"reader\" job now uses good instead of flaky"));
    }

    fn s2_for_message() -> Vec<RoleSwitch> {
        vec![RoleSwitch { role: "reader".into(), from: Some("flaky".into()), to: Some("good".into()), why: "flaky: gone".into() }]
    }

    #[test]
    fn a_busy_or_untested_model_is_not_held_against_its_role() {
        let (r, s) = run_roles(&[("flaky", Class::RateLimited), ("good", Class::Unprobed)], None);
        assert_eq!(r["resolved"]["reader"]["model"], "flaky");
        assert!(s.is_empty());
    }
}

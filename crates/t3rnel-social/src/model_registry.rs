//! The model registry written by Model Watch (`~/.t3rnel/model-registry.json`).
//!
//! A consumer names the job (a *role*, such as `moltbook_reader`) instead of keeping its own list of
//! model ids, and gets the models that currently work, best first. The registry is only believed while
//! it is fresh: Model Watch refreshes it every few hours, so an old file means Model Watch has stopped
//! and its answers may be stale; the consumer then uses its shipped default (and the log says so).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Model Watch runs every 4 hours; a day and a half without a refresh is a failure to notice.
pub const MAX_AGE_SECS: u64 = 36 * 3600;

/// Where the registry is: `T3RNEL_MODEL_REGISTRY`, else `~/.t3rnel/model-registry.json`.
pub fn path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("T3RNEL_MODEL_REGISTRY") {
        return Some(PathBuf::from(p));
    }
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".t3rnel").join("model-registry.json"))
}

/// The usable models of `role` in `registry`, best first. `None` when the registry is older than
/// [`MAX_AGE_SECS`] at `now`, has no such role, or the role has no usable model left.
pub fn usable_in(registry: &Value, role: &str, now: u64) -> Option<Vec<String>> {
    let made = registry["generated_at"].as_u64()?;
    if now.saturating_sub(made) > MAX_AGE_SECS {
        return None;
    }
    let names: Vec<String> = registry["usable"][role]
        .as_array()?
        .iter()
        .filter_map(|m| m.as_str().map(String::from))
        .collect();
    (!names.is_empty()).then_some(names)
}

/// [`usable_in`] for the registry file on disk, read fresh each time (it is small and rarely asked).
pub fn usable(role: &str) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(path()?).ok()?;
    let registry: Value = serde_json::from_str(&text).ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let found = usable_in(&registry, role, now);
    if found.is_none() {
        tracing::warn!(role, "model registry has no fresh usable models for this role; using the shipped default");
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reg(at: u64) -> Value {
        json!({"generated_at": at, "usable": {"reader": ["a", "b"], "empty": []}})
    }

    #[test]
    fn a_fresh_registry_answers_with_the_usable_models_in_order() {
        assert_eq!(usable_in(&reg(1000), "reader", 1000 + 3600), Some(vec!["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn a_stale_registry_is_not_believed() {
        assert!(usable_in(&reg(1000), "reader", 1000 + MAX_AGE_SECS).is_some(), "right at the limit still counts");
        assert!(usable_in(&reg(1000), "reader", 1000 + MAX_AGE_SECS + 1).is_none());
    }

    #[test]
    fn an_unknown_role_an_empty_role_or_a_malformed_file_answers_nothing() {
        assert!(usable_in(&reg(1000), "nope", 1000).is_none());
        assert!(usable_in(&reg(1000), "empty", 1000).is_none());
        assert!(usable_in(&json!({"usable": {"reader": ["a"]}}), "reader", 1000).is_none(), "no timestamp, no trust");
        assert!(usable_in(&json!("not an object"), "reader", 1000).is_none());
    }

    #[test]
    fn the_environment_names_the_file() {
        // Only this test sets the variable, and it restores it.
        let old = std::env::var("T3RNEL_MODEL_REGISTRY").ok();
        std::env::set_var("T3RNEL_MODEL_REGISTRY", "/x/y.json");
        assert_eq!(path(), Some(PathBuf::from("/x/y.json")));
        match old {
            Some(v) => std::env::set_var("T3RNEL_MODEL_REGISTRY", v),
            None => std::env::remove_var("T3RNEL_MODEL_REGISTRY"),
        }
    }
}

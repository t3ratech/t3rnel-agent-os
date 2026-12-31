//! Finds a provider's numbered keys among named values.
//!
//! ```text
//! ACME_API_KEY             first key
//! ACME_API_KEY_2           key 2, and so on; gaps are allowed
//! ACME_API_KEY_ACCOUNT     label for the first key
//! ACME_API_KEY_2_ACCOUNT   label for key 2
//! ```

use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroizing;

/// A key's value. It never appears in `Debug` output and is wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// The value itself, for the request header. Never log or store it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

/// A key found by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundKey {
    pub name: String,
    pub value: Secret,
    /// The label given to it, usually the account's e-mail address.
    pub account: Option<String>,
    /// It came from the encrypted store and not from the environment.
    pub from_store: bool,
    /// The environment has an entry of the same name, which is not used.
    pub hides_environment: bool,
    /// Later names that hold the same value. They count as this key.
    pub same_as: Vec<String>,
}

/// Find a provider's keys, in number order. `base` is the name of its first key.
///
/// The store wins over the environment when both have a name. Empty values are ignored.
pub fn find_keys(
    base: &str,
    store: &HashMap<String, String>,
    environment: &HashMap<String, String>,
) -> Vec<FoundKey> {
    let numbers: BTreeMap<u64, &String> = store
        .keys()
        .chain(environment.keys())
        .filter_map(|name| Some((key_number(base, name)?, name)))
        .collect();
    let mut found: Vec<FoundKey> = Vec::new();
    for name in numbers.into_values() {
        let stored = value_of(store, name);
        let in_environment = value_of(environment, name);
        let Some(value) = stored.or(in_environment) else {
            continue;
        };
        if let Some(first) = found.iter_mut().find(|key| key.value.expose() == value) {
            first.same_as.push(name.clone());
            continue;
        }
        let label = format!("{name}_ACCOUNT");
        found.push(FoundKey {
            name: name.clone(),
            value: Secret::new(value),
            account: value_of(store, &label)
                .or(value_of(environment, &label))
                .map(str::to_string),
            from_store: stored.is_some(),
            hides_environment: stored.is_some() && in_environment.is_some(),
            same_as: Vec::new(),
        });
    }
    found
}

fn value_of<'a>(values: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    values
        .get(name)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

/// Whether a name is that of one of a provider's keys, set or not.
pub fn is_key_name(base: &str, name: &str) -> bool {
    key_number(base, name).is_some()
}

/// 1 for the base name, n for `<base>_<n>`, `None` for anything else.
fn key_number(base: &str, name: &str) -> Option<u64> {
    let rest = name.strip_prefix(base)?;
    if rest.is_empty() {
        return Some(1);
    }
    let digits = rest.strip_prefix('_')?;
    if digits.starts_with('0') || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|number| *number >= 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "ACME_API_KEY";

    fn values(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    fn names(keys: &[FoundKey]) -> Vec<&str> {
        keys.iter().map(|key| key.name.as_str()).collect()
    }

    #[test]
    fn keys_come_in_number_order_and_gaps_are_allowed() {
        let env = values(&[
            ("ACME_API_KEY_10", "j"),
            ("ACME_API_KEY_2", "b"),
            ("ACME_API_KEY", "a"),
            ("ACME_API_KEY_2_ACCOUNT", "second@example.com"),
        ]);
        let keys = find_keys(BASE, &HashMap::new(), &env);
        assert_eq!(
            names(&keys),
            ["ACME_API_KEY", "ACME_API_KEY_2", "ACME_API_KEY_10"]
        );
        assert_eq!(keys[0].account, None);
        assert_eq!(keys[1].account.as_deref(), Some("second@example.com"));
    }

    #[test]
    fn a_first_key_is_not_required() {
        let env = values(&[("ACME_API_KEY_3", "c")]);
        let keys = find_keys(BASE, &HashMap::new(), &env);
        assert_eq!(names(&keys), ["ACME_API_KEY_3"]);
    }

    #[test]
    fn other_names_and_empty_values_are_not_keys() {
        let env = values(&[
            ("ACME_API_KEY_0", "x"),
            ("ACME_API_KEY_1", "x"),
            ("ACME_API_KEY_02", "x"),
            ("ACME_API_KEY_", "x"),
            ("ACME_API_KEY_2B", "x"),
            ("ACME_API_KEY_+2", "x"),
            ("ACME_API_KEYS", "x"),
            ("ACME_API_KEY_ACCOUNT", "first@example.com"),
            ("OTHER_API_KEY", "x"),
            ("ACME_API_KEY_4", "  "),
        ]);
        assert!(find_keys(BASE, &HashMap::new(), &env).is_empty());
    }

    #[test]
    fn the_store_wins_and_the_copy_is_reported() {
        let store = values(&[("ACME_API_KEY", "new")]);
        let env = values(&[("ACME_API_KEY", "old"), ("ACME_API_KEY_2", "b")]);
        let keys = find_keys(BASE, &store, &env);
        assert_eq!(keys[0].value.expose(), "new");
        assert!(keys[0].from_store && keys[0].hides_environment);
        assert!(!keys[1].from_store && !keys[1].hides_environment);
    }

    #[test]
    fn an_empty_stored_value_does_not_hide_the_environment() {
        let store = values(&[("ACME_API_KEY", "")]);
        let env = values(&[("ACME_API_KEY", "a")]);
        let keys = find_keys(BASE, &store, &env);
        assert_eq!(keys[0].value.expose(), "a");
        assert!(!keys[0].from_store && !keys[0].hides_environment);
    }

    #[test]
    fn the_same_value_twice_is_one_key() {
        let env = values(&[
            ("ACME_API_KEY", "a"),
            ("ACME_API_KEY_2", " a "),
            ("ACME_API_KEY_3", "c"),
        ]);
        let keys = find_keys(BASE, &HashMap::new(), &env);
        assert_eq!(names(&keys), ["ACME_API_KEY", "ACME_API_KEY_3"]);
        assert_eq!(keys[0].same_as, ["ACME_API_KEY_2"]);
    }

    #[test]
    fn debug_output_hides_the_value() {
        let env = values(&[("ACME_API_KEY", "planted-value")]);
        let keys = find_keys(BASE, &HashMap::new(), &env);
        assert!(!format!("{keys:?}").contains("planted-value"));
    }
}

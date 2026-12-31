//! The user's AI keys: where they are found, what is stored about them, and the order to use them in.
//!
//! Keys are found by name (`ACME_API_KEY`, `ACME_API_KEY_2`, ...) in the encrypted store and the
//! environment. The files are looked at before every use, so adding, replacing or removing a key
//! needs no restart.

use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use t3rnel_extensions::credentials::CredentialResolver;
use t3rnel_memory::llm_keys::{KeySettings, LlmKeyStore, StoredKey};
use t3rnel_router::{find_keys, FoundKey, KeyChange};
use t3rnel_types::error::T3rnelResult;
use tracing::{info, warn};

/// A key that was found, together with what is stored about it.
#[derive(Debug, Clone)]
pub struct PooledKey {
    pub found: FoundKey,
    pub stored: StoredKey,
}

impl PooledKey {
    /// The user's label for it, usually the account's e-mail address.
    pub fn account(&self) -> Option<&str> {
        let next_to_value = self.found.account.as_deref();
        self.stored.account.as_deref().or(next_to_value)
    }
}

pub struct KeyPool {
    credentials: Arc<Mutex<CredentialResolver>>,
    store: LlmKeyStore,
    known: Mutex<Known>,
}

/// Keys that were looked up, until a credential or a setting changes.
#[derive(Default)]
struct Known {
    /// Of the credentials when the keys were looked up.
    revision: u64,
    /// By provider and the name of its first key.
    keys: HashMap<(String, String), Vec<PooledKey>>,
}

impl KeyPool {
    pub fn new(credentials: Arc<Mutex<CredentialResolver>>, store: LlmKeyStore) -> Self {
        Self {
            credentials,
            store,
            known: Mutex::default(),
        }
    }

    /// A provider's keys in the order to use them. `base` is the name of its first key.
    pub fn keys(&self, provider: &str, base: &str) -> Vec<PooledKey> {
        let mut credentials = lock(&self.credentials);
        let mut known = lock(&self.known);
        credentials.refresh_if_changed();
        if known.revision != credentials.revision() {
            known.revision = credentials.revision();
            known.keys.clear();
        }
        let place = (provider.to_string(), base.to_string());
        if let Some(keys) = known.keys.get(&place) {
            return keys.clone();
        }
        let values = credentials.named_values();
        let mut keys: Vec<PooledKey> = find_keys(base, &values.store, &values.environment)
            .into_iter()
            .filter_map(|found| {
                match self
                    .store
                    .seen(provider, &found.name, &found.value, Utc::now())
                {
                    Ok(stored) => Some(PooledKey { found, stored }),
                    // Its settings are unknown: it may be switched off or reserved.
                    Err(e) => {
                        warn!(key = %found.name, error = %e, "Leaving out an AI key");
                        None
                    }
                }
            })
            .collect();
        // Stable, so keys without a place of their own stay in number order after the others.
        keys.sort_by_key(|key| key.stored.position.unwrap_or(i64::MAX));
        known.keys.insert(place, keys.clone());
        keys
    }

    /// Remember what a call to a provider showed about a key.
    pub fn learn(&self, provider: &str, name: &str, change: &KeyChange) {
        match change {
            KeyChange::Works => info!(provider, key = %name, "AI key works"),
            KeyChange::Rests(pause) => {
                info!(provider, key = %name, model = ?pause.model, until = %pause.until, "AI key is out of quota")
            }
            KeyChange::Rejected => {
                warn!(provider, key = %name, "The provider no longer accepts this AI key: replace it")
            }
        }
        if let Err(e) = self.store.learn(provider, name, change, Utc::now()) {
            warn!(key = %name, error = %e, "Could not store the state of an AI key");
        }
        self.look_again(name);
    }

    /// Change a key's settings.
    pub fn update(&self, name: &str, settings: &KeySettings) -> T3rnelResult<()> {
        let updated = self.store.update(name, settings);
        self.look_again(name);
        updated
    }

    /// Let a key be tried again at a provider although it was rejected or is resting there.
    pub fn retry(&self, provider: &str, name: &str) -> T3rnelResult<()> {
        let result = self.store.retry(provider, name, Utc::now());
        self.look_again(name);
        result
    }

    /// Put a key at a place among its provider's keys. 1 is used first; a place past the end is last.
    pub fn move_to(
        &self,
        provider: &str,
        base: &str,
        name: &str,
        place: usize,
    ) -> T3rnelResult<()> {
        let mut names: Vec<String> = self
            .keys(provider, base)
            .into_iter()
            .map(|key| key.found.name)
            .collect();
        names.retain(|other| other != name);
        names.insert(place.saturating_sub(1).min(names.len()), name.to_string());
        for (position, name) in (1..).zip(&names) {
            let settings = KeySettings {
                position: Some(position),
                ..Default::default()
            };
            self.store.update(name, &settings)?;
        }
        self.look_again(name);
        Ok(())
    }

    /// Forget the settings and state of a key that was removed.
    pub fn forget(&self, name: &str) -> T3rnelResult<()> {
        let result = self.store.forget(name);
        self.look_again(name);
        result
    }

    fn look_again(&self, name: &str) {
        lock(&self.known)
            .keys
            .retain(|_, keys| keys.iter().all(|key| key.found.name != name));
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use t3rnel_memory::MemorySubstrate;
    use t3rnel_router::KeyState;

    struct Fixture {
        folder: tempfile::TempDir,
        credentials: Arc<Mutex<CredentialResolver>>,
        pool: KeyPool,
    }

    impl Fixture {
        fn new(lines: &str) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let path = folder.path().join(".env");
            std::fs::write(&path, lines).unwrap();
            let credentials = Arc::new(Mutex::new(CredentialResolver::new(None, &[&path])));
            let store = MemorySubstrate::open_in_memory(0.1).unwrap().llm_keys();
            let pool = KeyPool::new(Arc::clone(&credentials), store);
            Self {
                folder,
                credentials,
                pool,
            }
        }

        fn write(&self, lines: &str) {
            std::fs::write(self.folder.path().join(".env"), lines).unwrap();
        }

        fn names(&self) -> Vec<String> {
            let keys = self.pool.keys("acme", "POOLTEST_API_KEY");
            keys.into_iter().map(|key| key.found.name).collect()
        }
    }

    #[test]
    fn a_third_key_joins_and_a_removed_one_leaves_while_running() {
        let test = Fixture::new("POOLTEST_API_KEY=a\nPOOLTEST_API_KEY_2=b\n");
        assert_eq!(test.names(), ["POOLTEST_API_KEY", "POOLTEST_API_KEY_2"]);
        test.write("POOLTEST_API_KEY=a\nPOOLTEST_API_KEY_2=b\nPOOLTEST_API_KEY_3=c\n");
        assert_eq!(test.names().len(), 3);
        test.write("POOLTEST_API_KEY_3=c\n");
        assert_eq!(test.names(), ["POOLTEST_API_KEY_3"]);
    }

    #[test]
    fn a_new_key_is_found_also_when_something_else_read_the_file_first() {
        let test = Fixture::new("POOLTEST_API_KEY=a\n");
        assert_eq!(test.names().len(), 1);
        test.write("POOLTEST_API_KEY=a\nPOOLTEST_API_KEY_2=b\n");
        assert!(lock(&test.credentials).refresh_if_changed());
        assert_eq!(test.names().len(), 2);
    }

    #[test]
    fn the_users_order_comes_first_and_the_rest_follow_by_number() {
        let test = Fixture::new("POOLTEST_API_KEY=a\nPOOLTEST_API_KEY_2=b\nPOOLTEST_API_KEY_3=c\n");
        test.names();
        let first = KeySettings {
            position: Some(1),
            ..Default::default()
        };
        test.pool.update("POOLTEST_API_KEY_3", &first).unwrap();
        assert_eq!(
            test.names(),
            [
                "POOLTEST_API_KEY_3",
                "POOLTEST_API_KEY",
                "POOLTEST_API_KEY_2"
            ]
        );
    }

    #[test]
    fn a_key_can_be_moved_to_any_place() {
        let test = Fixture::new("POOLTEST_API_KEY=a\nPOOLTEST_API_KEY_2=b\nPOOLTEST_API_KEY_3=c\n");
        let place = |name: &str, place| {
            test.pool
                .move_to("acme", "POOLTEST_API_KEY", name, place)
                .unwrap();
            test.names()
        };
        let (one, two, three) = (
            "POOLTEST_API_KEY",
            "POOLTEST_API_KEY_2",
            "POOLTEST_API_KEY_3",
        );
        assert_eq!(place(three, 1), [three, one, two]);
        assert_eq!(place(three, 2), [one, three, two]);
        assert_eq!(place(one, 99), [three, two, one]);
    }

    #[test]
    fn a_rejected_key_is_untested_again_once_its_value_is_replaced() {
        let test = Fixture::new("POOLTEST_API_KEY=a\n");
        let state = || {
            test.pool.keys("acme", "POOLTEST_API_KEY")[0]
                .stored
                .key
                .state
        };
        assert_eq!(state(), KeyState::Untested);
        test.pool
            .learn("acme", "POOLTEST_API_KEY", &KeyChange::Rejected);
        assert_eq!(state(), KeyState::Rejected);
        test.write("POOLTEST_API_KEY=another\n");
        assert_eq!(state(), KeyState::Untested);
    }

    #[test]
    fn the_users_label_wins_over_the_one_next_to_the_key() {
        let test = Fixture::new("POOLTEST_API_KEY=a\nPOOLTEST_API_KEY_ACCOUNT=one@example.com\n");
        let account = || {
            let keys = test.pool.keys("acme", "POOLTEST_API_KEY");
            keys[0].account().map(str::to_string)
        };
        assert_eq!(account().as_deref(), Some("one@example.com"));
        let label = KeySettings {
            account: Some("mine".into()),
            ..Default::default()
        };
        test.pool.update("POOLTEST_API_KEY", &label).unwrap();
        assert_eq!(account().as_deref(), Some("mine"));
    }
}

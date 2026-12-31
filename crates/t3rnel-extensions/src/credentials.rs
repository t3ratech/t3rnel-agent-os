//! Credential resolution chain — resolves secrets from multiple sources.
//!
//! Resolution order:
//! 1. Encrypted vault (`~/.t3rnel/vault.enc`)
//! 2. Dotenv file (`~/.t3rnel/.env`)
//! 3. Process environment variable
//! 4. Interactive prompt (CLI only, when `interactive` is true)

use crate::vault::CredentialVault;
use crate::ExtensionResult;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// Size and time of a file when it was last read; `None` when it was not there.
type FileStamp = Option<(u64, SystemTime)>;

/// Credential resolver — tries multiple sources in priority order.
pub struct CredentialResolver {
    /// Reference to the credential vault.
    vault: Option<CredentialVault>,
    /// Dotenv entries (loaded from `~/.t3rnel/.env`).
    dotenv: HashMap<String, String>,
    /// Process environment values that are only copies of a dotenv file's. The file decides
    /// about them: once a line is removed there, the copy no longer counts.
    copied_from_files: HashMap<String, String>,
    /// Whether to prompt interactively as a last resort.
    interactive: bool,
    /// On-disk vault location, kept so `refresh` can re-unlock after the
    /// file changed underneath a long-running process (e.g. `t3rnel
    /// vault set` while the daemon is up).
    vault_path: Option<PathBuf>,
    /// Dotenv files in priority order, kept for `refresh`.
    dotenv_paths: Vec<PathBuf>,
    /// The vault and dotenv files as they were when last read.
    stamps: Vec<FileStamp>,
    /// See [`Self::revision`].
    revision: u64,
}

/// Every credential by name, for finding a provider's numbered keys.
pub struct NamedValues {
    /// Entries of the encrypted vault.
    pub store: HashMap<String, String>,
    /// Dotenv files and the process environment.
    pub environment: HashMap<String, String>,
}

impl CredentialResolver {
    /// Create a resolver with optional vault and dotenv paths.
    /// Multiple dotenv paths are merged; earlier paths take priority.
    pub fn new(vault: Option<CredentialVault>, dotenv_paths: &[&Path]) -> Self {
        let mut resolver = Self {
            vault,
            dotenv: HashMap::new(),
            copied_from_files: HashMap::new(),
            interactive: false,
            vault_path: None,
            dotenv_paths: dotenv_paths.iter().map(|p| p.to_path_buf()).collect(),
            stamps: Vec::new(),
            revision: 0,
        };
        resolver.stamps = resolver.current_stamps();
        resolver.read_dotenv_files();
        resolver
    }

    /// Record the vault file location so `refresh` can re-unlock it.
    /// Call after `new` — the vault itself is already unlocked there.
    pub fn track_vault_path(&mut self, vault_path: PathBuf) {
        self.vault_path = Some(vault_path);
        self.stamps = self.current_stamps();
    }

    /// Re-read the vault and dotenv files from disk. Needed on hot-reload
    /// paths: `resolve` serves an in-memory snapshot taken at boot, so a
    /// `t3rnel vault set` or `.env` edit made while the daemon runs is
    /// invisible until this runs. A missing/unlockable vault keeps the
    /// previous one rather than dropping credentials.
    pub fn refresh(&mut self) {
        self.revision += 1;
        // Taken first: a file that changes while it is read is read again next time.
        self.stamps = self.current_stamps();
        if let Some(ref vp) = self.vault_path {
            if vp.exists() {
                let mut v = CredentialVault::new(vp.clone());
                if v.unlock().is_ok() {
                    self.vault = Some(v);
                }
            }
        }
        self.read_dotenv_files();
    }

    /// [`Self::refresh`], but only when one of the files changed. Returns whether it did. Costs one
    /// file lookup per file, so it can run before every AI call.
    pub fn refresh_if_changed(&mut self) -> bool {
        let changed = self.stamps != self.current_stamps();
        if changed {
            self.refresh();
        }
        changed
    }

    /// Goes up whenever a credential may have changed. Someone who keeps what they looked up here can
    /// tell by it that it is out of date, whoever noticed the change first.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn current_stamps(&self) -> Vec<FileStamp> {
        self.vault_path
            .iter()
            .chain(&self.dotenv_paths)
            .map(|path| {
                let file = std::fs::metadata(path).ok()?;
                Some((file.len(), file.modified().ok()?))
            })
            .collect()
    }

    /// Files that cannot be read leave the previous entries in place.
    fn read_dotenv_files(&mut self) {
        let mut dotenv = HashMap::new();
        for path in &self.dotenv_paths {
            match load_dotenv(path) {
                Ok(entries) => {
                    for (k, v) in entries {
                        dotenv.entry(k).or_insert(v);
                    }
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "Could not read credentials file");
                    return;
                }
            }
        }
        for (name, value) in &dotenv {
            if std::env::var(name).is_ok_and(|in_process| in_process == *value) {
                self.copied_from_files.insert(name.clone(), value.clone());
            }
        }
        self.dotenv = dotenv;
    }

    /// Every credential by name. Unlike [`Self::resolve`] it shows which source each one is from.
    pub fn named_values(&self) -> NamedValues {
        let store = self
            .vault
            .iter()
            .filter(|vault| vault.is_unlocked())
            .flat_map(|vault| {
                let names = vault.list_keys().into_iter();
                names.filter_map(|name| Some((name.to_string(), vault.get(name)?.to_string())))
            })
            .collect();
        let mut environment: HashMap<String, String> = std::env::vars_os()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .filter(|(name, value)| !self.is_copy(name, value))
            .collect();
        environment.extend(self.dotenv.clone());
        NamedValues { store, environment }
    }

    /// Enable interactive prompting as a last-resort source.
    pub fn with_interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }

    /// Resolve a credential by key, trying all sources in order.
    pub fn resolve(&self, key: &str) -> Option<Zeroizing<String>> {
        // 1. Vault
        if let Some(ref vault) = self.vault {
            if vault.is_unlocked() {
                if let Some(val) = vault.get(key) {
                    debug!("Credential '{}' resolved from vault", key);
                    return Some(val);
                }
            }
        }

        // 2. Dotenv file
        if let Some(val) = self.dotenv.get(key) {
            debug!("Credential '{}' resolved from .env", key);
            return Some(Zeroizing::new(val.clone()));
        }

        // 3. Environment variable
        if let Some(val) = self.process_value(key) {
            debug!("Credential '{}' resolved from env var", key);
            return Some(Zeroizing::new(val));
        }

        // 4. Interactive prompt (CLI only)
        if self.interactive {
            if let Some(val) = prompt_secret(key) {
                debug!("Credential '{}' resolved from interactive prompt", key);
                return Some(val);
            }
        }

        None
    }

    /// Check if a credential is available (without prompting).
    pub fn has_credential(&self, key: &str) -> bool {
        // Check vault
        if let Some(ref vault) = self.vault {
            if vault.is_unlocked() && vault.get(key).is_some() {
                return true;
            }
        }
        // Check dotenv
        if self.dotenv.contains_key(key) {
            return true;
        }
        // Check env
        self.process_value(key).is_some()
    }

    /// A value from the process environment, unless it is a copy of a line since removed.
    fn process_value(&self, key: &str) -> Option<String> {
        let value = std::env::var(key).ok()?;
        (!self.is_copy(key, &value)).then_some(value)
    }

    fn is_copy(&self, name: &str, value: &str) -> bool {
        self.copied_from_files
            .get(name)
            .is_some_and(|copy| copy == value)
    }

    /// Resolve all required credentials for an integration.
    /// Returns a map of env_var_name -> value for all resolved credentials.
    pub fn resolve_all(&self, keys: &[&str]) -> HashMap<String, Zeroizing<String>> {
        let mut result = HashMap::new();
        for key in keys {
            if let Some(val) = self.resolve(key) {
                result.insert(key.to_string(), val);
            }
        }
        result
    }

    /// Check which credentials are missing.
    pub fn missing_credentials(&self, keys: &[&str]) -> Vec<String> {
        keys.iter()
            .filter(|k| !self.has_credential(k))
            .map(|k| k.to_string())
            .collect()
    }

    /// Store a credential in the vault (if available).
    pub fn store_in_vault(&mut self, key: &str, value: Zeroizing<String>) -> ExtensionResult<()> {
        if let Some(ref mut vault) = self.vault {
            vault.set(key.to_string(), value)?;
            self.revision += 1;
            Ok(())
        } else {
            Err(crate::ExtensionError::Vault(
                "No vault configured".to_string(),
            ))
        }
    }

    /// Clear a credential from the in-memory dotenv cache.
    /// Call this when a key is deleted via the dashboard so the resolver
    /// doesn't return a stale value from the boot-time snapshot.
    pub fn clear_dotenv_cache(&mut self, key: &str) {
        self.dotenv.remove(key);
        self.revision += 1;
    }

    /// Remove a credential from the vault (if available).
    pub fn remove_from_vault(&mut self, key: &str) -> ExtensionResult<bool> {
        if let Some(ref mut vault) = self.vault {
            self.revision += 1;
            vault.remove(key)
        } else {
            Err(crate::ExtensionError::Vault(
                "No vault configured".to_string(),
            ))
        }
    }
}

/// Load a dotenv file. A file that is not there is empty.
fn load_dotenv(path: &Path) -> Result<HashMap<String, String>, std::io::Error> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(parse_dotenv(&content).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(e),
    }
}

/// Names and values of a dotenv file. Comments, blank lines and lines without `=` are left out;
/// quotes around a whole value are removed.
pub fn parse_dotenv(content: &str) -> impl Iterator<Item = (String, String)> + '_ {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.trim().to_string(), unquoted(value.trim()).to_string()))
}

fn unquoted(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value)
}

/// Prompt the user interactively for a secret value.
fn prompt_secret(key: &str) -> Option<Zeroizing<String>> {
    use std::io::{self, Write};

    eprint!("Enter value for {}: ", key);
    io::stderr().flush().ok()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input).ok()?;
    let trimmed = input.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(Zeroizing::new(trimmed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_dotenv_basic() {
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        std::fs::write(
            &env_path,
            r#"
# Comment
GITHUB_TOKEN=ghp_test123
SLACK_TOKEN="xoxb-quoted"
EMPTY=
SINGLE_QUOTED='single'
"#,
        )
        .unwrap();

        let map = load_dotenv(&env_path).unwrap();
        assert_eq!(map.get("GITHUB_TOKEN").unwrap(), "ghp_test123");
        assert_eq!(map.get("SLACK_TOKEN").unwrap(), "xoxb-quoted");
        assert_eq!(map.get("EMPTY").unwrap(), "");
        assert_eq!(map.get("SINGLE_QUOTED").unwrap(), "single");
    }

    #[test]
    fn load_dotenv_nonexistent() {
        let map = load_dotenv(Path::new("/nonexistent/.env")).unwrap();
        assert!(map.is_empty());
    }

    #[test]
    fn resolver_env_var() {
        std::env::set_var("TEST_CRED_RESOLVE_123", "from_env");
        let resolver = CredentialResolver::new(None, &[]);
        let val = resolver.resolve("TEST_CRED_RESOLVE_123").unwrap();
        assert_eq!(val.as_str(), "from_env");
        assert!(resolver.has_credential("TEST_CRED_RESOLVE_123"));
        std::env::remove_var("TEST_CRED_RESOLVE_123");
    }

    #[test]
    fn resolver_dotenv_overrides_env() {
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        std::fs::write(&env_path, "TEST_CRED_DOT_456=from_dotenv\n").unwrap();

        std::env::set_var("TEST_CRED_DOT_456", "from_env");

        let resolver = CredentialResolver::new(None, &[&env_path]);
        let val = resolver.resolve("TEST_CRED_DOT_456").unwrap();
        assert_eq!(val.as_str(), "from_dotenv"); // dotenv takes priority

        std::env::remove_var("TEST_CRED_DOT_456");
    }

    #[test]
    fn resolver_missing_credentials() {
        let resolver = CredentialResolver::new(None, &[]);
        let missing = resolver.missing_credentials(&["DEFINITELY_NOT_SET_XYZ_789"]);
        assert_eq!(missing, vec!["DEFINITELY_NOT_SET_XYZ_789"]);
    }

    #[test]
    fn resolver_resolve_all() {
        std::env::set_var("TEST_MULTI_A", "a_val");
        std::env::set_var("TEST_MULTI_B", "b_val");

        let resolver = CredentialResolver::new(None, &[]);
        let resolved = resolver.resolve_all(&["TEST_MULTI_A", "TEST_MULTI_B", "TEST_MULTI_C"]);
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved["TEST_MULTI_A"].as_str(), "a_val");
        assert_eq!(resolved["TEST_MULTI_B"].as_str(), "b_val");

        std::env::remove_var("TEST_MULTI_A");
        std::env::remove_var("TEST_MULTI_B");
    }

    #[test]
    fn a_lone_quote_is_a_value_and_not_a_crash() {
        let entries: HashMap<_, _> = parse_dotenv("A=\"\nB='\nC=\"\"\nD='x\"\n").collect();
        assert_eq!(entries["A"], "\"");
        assert_eq!(entries["B"], "'");
        assert_eq!(entries["C"], "");
        assert_eq!(entries["D"], "'x\"");
    }

    #[test]
    fn a_key_added_to_a_file_is_found_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        let mut resolver = CredentialResolver::new(None, &[&path]);
        assert!(!resolver.refresh_if_changed());

        std::fs::write(&path, "TEST_ADDED_KEY=one\n").unwrap();
        assert!(resolver.refresh_if_changed());
        assert_eq!(resolver.named_values().environment["TEST_ADDED_KEY"], "one");
        assert!(!resolver.refresh_if_changed(), "nothing changed since");

        std::fs::write(&path, "TEST_ADDED_KEY=one\nTEST_ADDED_KEY_2=two\n").unwrap();
        assert!(resolver.refresh_if_changed());
        let found = resolver.named_values().environment;
        assert_eq!(found["TEST_ADDED_KEY_2"], "two");
    }

    #[test]
    fn a_line_removed_from_a_file_is_gone_although_the_process_has_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        std::fs::write(&path, "TEST_COPIED_KEY=same\nTEST_OWN_KEY=file\n").unwrap();
        std::env::set_var("TEST_COPIED_KEY", "same");
        std::env::set_var("TEST_OWN_KEY", "process");
        let mut resolver = CredentialResolver::new(None, &[&path]);

        std::fs::remove_file(&path).unwrap();
        assert!(resolver.refresh_if_changed());
        let found = resolver.named_values().environment;
        assert!(!found.contains_key("TEST_COPIED_KEY"));
        assert!(resolver.resolve("TEST_COPIED_KEY").is_none());
        assert!(!resolver.has_credential("TEST_COPIED_KEY"));
        assert_eq!(found["TEST_OWN_KEY"], "process", "it was set on its own");

        std::env::set_var("TEST_COPIED_KEY", "replaced");
        let replaced = resolver.resolve("TEST_COPIED_KEY").unwrap();
        assert_eq!(replaced.as_str(), "replaced", "a new value is not a copy");

        std::env::remove_var("TEST_COPIED_KEY");
        std::env::remove_var("TEST_OWN_KEY");
    }

    #[test]
    fn a_file_that_cannot_be_read_keeps_the_keys_already_known() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        std::fs::write(&path, "TEST_KEPT_KEY=kept\n").unwrap();
        let mut resolver = CredentialResolver::new(None, &[&path]);

        // A folder in its place exists but cannot be read as a file.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(resolver.refresh_if_changed());
        assert_eq!(resolver.resolve("TEST_KEPT_KEY").unwrap().as_str(), "kept");
    }

    #[test]
    fn vault_entries_are_named_as_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = CredentialVault::new(dir.path().join("vault.enc"));
        vault.init_with_key(Zeroizing::new([7u8; 32])).unwrap();
        let value = Zeroizing::new("stored".to_string());
        vault.set("TEST_STORED_KEY".to_string(), value).unwrap();
        let found = CredentialResolver::new(Some(vault), &[]).named_values();
        assert_eq!(found.store["TEST_STORED_KEY"], "stored");
        assert!(!found.environment.contains_key("TEST_STORED_KEY"));
    }
}

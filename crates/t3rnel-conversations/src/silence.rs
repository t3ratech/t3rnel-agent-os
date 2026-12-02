//! Runtime silences (comms spec §6.4): `/mute <route> <duration>` and
//! `/ack <signature> [duration]` write timed suppressions to one JSON file
//! under the conversations state dir. The pipeline checks `route:*` keys
//! per matched route; the telemetry service checks `sig:*` keys per fired
//! alert. Entries expire on their own — no unmute command needed.

use std::collections::HashSet;
use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// One timed suppression. `key` is `route:<name|dest|#channel>` or
/// `sig:<alert signature>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SilenceEntry {
    pub key: String,
    pub until: DateTime<Utc>,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SilenceFile {
    #[serde(default)]
    entries: Vec<SilenceEntry>,
}

/// File-backed silence list. Reads are cheap (one small JSON file); writes
/// prune expired entries so the file never grows unboundedly.
pub struct SilenceStore {
    path: PathBuf,
}

impl SilenceStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// `<conversations dir>/silences.json` next to conversations.db.
    pub fn for_db(db_path: &std::path::Path) -> Self {
        let dir = db_path.parent().unwrap_or_else(|| std::path::Path::new("."));
        Self::new(dir.join("silences.json"))
    }

    fn load_file(&self) -> SilenceFile {
        std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_file(&self, file: &SilenceFile) {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        if let Ok(json) = serde_json::to_string_pretty(file) {
            let _ = std::fs::write(&self.path, json);
        }
    }

    /// Add (or replace) a silence. Returns the stored entry.
    pub fn add(&self, key: &str, ttl: Duration, by: &str, note: &str) -> SilenceEntry {
        let now = Utc::now();
        let mut file = self.load_file();
        file.entries.retain(|e| e.until > now && e.key != key);
        let entry = SilenceEntry {
            key: key.to_string(),
            until: now + ttl,
            by: by.to_string(),
            note: note.to_string(),
        };
        file.entries.push(entry.clone());
        self.save_file(&file);
        entry
    }

    /// Keys of all currently-active silences (expired entries are dropped
    /// on the next write, reads just filter).
    pub fn active_keys(&self, now: DateTime<Utc>) -> HashSet<String> {
        self.load_file()
            .entries
            .into_iter()
            .filter(|e| e.until > now)
            .map(|e| e.key)
            .collect()
    }

    /// First active entry matching any candidate key, if any.
    pub fn find(&self, candidates: &[String], now: DateTime<Utc>) -> Option<SilenceEntry> {
        self.load_file()
            .entries
            .into_iter()
            .find(|e| e.until > now && candidates.iter().any(|c| c == &e.key))
    }

    /// Active entries for `/status` display.
    pub fn active(&self, now: DateTime<Utc>) -> Vec<SilenceEntry> {
        let mut v: Vec<_> = self
            .load_file()
            .entries
            .into_iter()
            .filter(|e| e.until > now)
            .collect();
        v.sort_by(|a, b| a.until.cmp(&b.until));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_find_expire() {
        let dir = tempfile::tempdir().unwrap();
        let store = SilenceStore::new(dir.path().join("silences.json"));
        let e = store.add("route:jobs", Duration::hours(1), "U1", "test");
        assert_eq!(e.key, "route:jobs");
        let now = Utc::now();
        assert!(store
            .find(&["route:jobs".into(), "route:slack:#jobs".into()], now)
            .is_some());
        assert!(store.find(&["route:other".into()], now).is_none());
        // Expired entries don't match.
        let past = e.until + Duration::seconds(1);
        assert!(store.find(&["route:jobs".into()], past).is_none());
        // active_keys reflects only live entries.
        assert!(store.active_keys(now).contains("route:jobs"));
        assert!(!store.active_keys(past).contains("route:jobs"));
    }

    #[test]
    fn readd_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let store = SilenceStore::new(dir.path().join("silences.json"));
        store.add("sig:abc", Duration::minutes(5), "U1", "");
        store.add("sig:abc", Duration::hours(2), "U2", "");
        let active = store.active(Utc::now());
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].by, "U2");
    }
}

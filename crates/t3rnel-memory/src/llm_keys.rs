//! Settings of AI keys, and what real calls showed about each one.
//!
//! Values stay where the user keeps them. Only a salted fingerprint is stored here, so that a key
//! whose value was replaced starts afresh instead of staying rejected.

use crate::llm_calls::{lock, memory_error, timestamp};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use t3rnel_router::{Key, KeyChange, KeyState, Pause, Secret, Tier};
use t3rnel_types::error::{T3rnelError, T3rnelResult};

/// A key as stored: the part the router needs, and the rest that is only shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKey {
    pub key: Key,
    /// The user's place for it. Keys without one follow, in the order of their numbers.
    pub position: Option<i64>,
    /// The user's label. It wins over the one next to the key's value.
    pub account: Option<String>,
    pub state_since: Option<DateTime<Utc>>,
    pub last_ok_at: Option<DateTime<Utc>>,
}

/// Changes to a key's settings. An absent field stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeySettings {
    pub enabled: Option<bool>,
    pub position: Option<i64>,
    pub account: Option<String>,
    pub tier: Option<TierName>,
    pub reserved_for: Option<Vec<String>>,
}

/// [`Tier`] as it is written in the API and the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierName {
    Free,
    Paid,
    Unknown,
}

impl TierName {
    fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Paid => "paid",
            Self::Unknown => "unknown",
        }
    }
}

impl From<Tier> for TierName {
    fn from(tier: Tier) -> Self {
        match tier {
            Tier::Free => Self::Free,
            Tier::Paid => Self::Paid,
            Tier::Unknown => Self::Unknown,
        }
    }
}

pub struct LlmKeyStore {
    conn: Arc<Mutex<Connection>>,
}

impl LlmKeyStore {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// Return what is stored about a key that was found, adding it when it is new. When its value is
    /// not the one seen before, what was learned about the old value is forgotten.
    pub fn seen(&self, name: &str, value: &Secret, now: DateTime<Utc>) -> T3rnelResult<StoredKey> {
        let mut conn = lock(&self.conn)?;
        let change = conn.transaction().map_err(memory_error)?;
        let known: Option<(String, String)> = change
            .query_row(
                "SELECT salt, fingerprint FROM llm_keys WHERE name = ?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(memory_error)?;
        let same = known.is_some_and(|(salt, print)| fingerprint(&salt, value) == print);
        if !same {
            let salt = uuid::Uuid::new_v4().to_string();
            change
                .execute(
                    "INSERT INTO llm_keys (name, state_since, salt, fingerprint)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(name) DO UPDATE SET state = 'untested', last_ok_at = NULL,
                        state_since = excluded.state_since, salt = excluded.salt,
                        fingerprint = excluded.fingerprint",
                    params![name, timestamp(now), salt, fingerprint(&salt, value)],
                )
                .map_err(memory_error)?;
            change
                .execute("DELETE FROM llm_key_pauses WHERE key_name = ?1", [name])
                .map_err(memory_error)?;
        }
        let stored = read(&change, name)?.ok_or_else(|| unknown(name))?;
        change.commit().map_err(memory_error)?;
        Ok(stored)
    }

    /// Store what a call showed about a key.
    pub fn learn(&self, name: &str, change: &KeyChange, now: DateTime<Utc>) -> T3rnelResult<()> {
        let conn = lock(&self.conn)?;
        let now = timestamp(now);
        let set_state = |state: &str, last_ok_at: Option<&str>| {
            conn.execute(
                "UPDATE llm_keys SET state = ?2, last_ok_at = COALESCE(?4, last_ok_at),
                    state_since = CASE WHEN state = ?2 THEN state_since ELSE ?3 END
                 WHERE name = ?1",
                params![name, state, now, last_ok_at],
            )
        };
        match change {
            KeyChange::Works => set_state("working", Some(&now)),
            KeyChange::Rejected => set_state("rejected", None),
            KeyChange::Rests(pause) => conn.execute(
                "INSERT INTO llm_key_pauses (key_name, model, until)
                 SELECT name, ?2, ?3 FROM llm_keys WHERE name = ?1
                 ON CONFLICT(key_name, model) DO UPDATE SET until = excluded.until",
                params![
                    name,
                    pause.model.as_deref().unwrap_or(""),
                    timestamp(pause.until)
                ],
            ),
        }
        .map_err(memory_error)?;
        Ok(())
    }

    /// Change a key's settings. Fails when the key was never seen.
    pub fn update(&self, name: &str, settings: &KeySettings) -> T3rnelResult<StoredKey> {
        let conn = lock(&self.conn)?;
        let reserved_for = settings
            .reserved_for
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| T3rnelError::Memory(e.to_string()))?;
        conn.execute(
            "UPDATE llm_keys SET enabled = COALESCE(?2, enabled),
                position = COALESCE(?3, position), account = COALESCE(?4, account),
                tier = COALESCE(?5, tier), reserved_for = COALESCE(?6, reserved_for)
             WHERE name = ?1",
            params![
                name,
                settings.enabled,
                settings.position,
                settings.account,
                settings.tier.map(TierName::as_str),
                reserved_for,
            ],
        )
        .map_err(memory_error)?;
        read(&conn, name)?.ok_or_else(|| unknown(name))
    }

    /// Let a key be tried again, whatever was learned about it before.
    pub fn retry(&self, name: &str, now: DateTime<Utc>) -> T3rnelResult<()> {
        let mut conn = lock(&self.conn)?;
        let change = conn.transaction().map_err(memory_error)?;
        change
            .execute(
                "UPDATE llm_keys SET state = 'untested', state_since = ?2 WHERE name = ?1",
                params![name, timestamp(now)],
            )
            .map_err(memory_error)?;
        change
            .execute("DELETE FROM llm_key_pauses WHERE key_name = ?1", [name])
            .map_err(memory_error)?;
        change.commit().map_err(memory_error)
    }
}

fn unknown(name: &str) -> T3rnelError {
    T3rnelError::Memory(format!("no AI key is named '{name}'"))
}

fn fingerprint(salt: &str, value: &Secret) -> String {
    let mut hash = Sha256::new();
    hash.update(salt.as_bytes());
    hash.update(value.expose().as_bytes());
    hex::encode(hash.finalize())
}

fn read(conn: &Connection, name: &str) -> T3rnelResult<Option<StoredKey>> {
    let mut statement = conn
        .prepare("SELECT model, until FROM llm_key_pauses WHERE key_name = ?1 ORDER BY model")
        .map_err(memory_error)?;
    let pauses = statement
        .query_map([name], |row| {
            Ok(Pause {
                model: Some(row.get(0)?).filter(|model: &String| !model.is_empty()),
                until: row.get(1)?,
            })
        })
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(memory_error)?;
    conn.query_row(
        "SELECT name, enabled, position, account, tier, reserved_for, state, state_since, last_ok_at
         FROM llm_keys WHERE name = ?1",
        [name],
        |row| stored_key(row, pauses),
    )
    .optional()
    .map_err(memory_error)
}

fn stored_key(row: &Row<'_>, pauses: Vec<Pause>) -> rusqlite::Result<StoredKey> {
    let tier = match row.get::<_, String>(4)?.as_str() {
        "free" => Tier::Free,
        "paid" => Tier::Paid,
        _ => Tier::Unknown,
    };
    let state = match row.get::<_, String>(6)?.as_str() {
        "working" => KeyState::Working,
        "rejected" => KeyState::Rejected,
        _ => KeyState::Untested,
    };
    // An unreadable list must not open a reserved key to everyone.
    let reserved_for = serde_json::from_str(&row.get::<_, String>(5)?).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(StoredKey {
        key: Key {
            name: row.get(0)?,
            enabled: row.get(1)?,
            tier,
            reserved_for,
            state,
            pauses,
        },
        position: row.get(2)?,
        account: row.get::<_, Option<String>>(3)?.filter(|a| !a.is_empty()),
        state_since: row.get(7)?,
        last_ok_at: row.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::run_migrations;
    use chrono::TimeZone;

    fn store() -> LlmKeyStore {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();
        LlmKeyStore::new(Arc::new(Mutex::new(conn)))
    }

    fn at(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2027, 1, 1, hour, 0, 0).unwrap()
    }

    #[test]
    fn a_new_key_is_on_untested_and_of_unknown_cost() {
        let found = store().seen("K", &Secret::new("a"), at(1)).unwrap();
        assert_eq!(found.key, Key::new("K", Tier::Unknown));
        assert_eq!(found.state_since, Some(at(1)));
        assert_eq!((found.position, found.account), (None, None));
    }

    #[test]
    fn what_was_learned_stays_until_the_value_is_replaced() {
        let store = store();
        let old = Secret::new("old");
        store.seen("K", &old, at(1)).unwrap();
        let off = KeySettings {
            enabled: Some(false),
            tier: Some(TierName::Free),
            ..Default::default()
        };
        store.update("K", &off).unwrap();
        let pause = Pause {
            model: Some("m".into()),
            until: at(9),
        };
        store
            .learn("K", &KeyChange::Rests(pause.clone()), at(2))
            .unwrap();
        store.learn("K", &KeyChange::Rejected, at(3)).unwrap();

        let same = store.seen("K", &old, at(4)).unwrap();
        assert_eq!(same.key.state, KeyState::Rejected);
        assert_eq!(same.state_since, Some(at(3)));
        assert_eq!(same.key.pauses, [pause]);

        let replaced = store.seen("K", &Secret::new("new"), at(5)).unwrap();
        assert_eq!(replaced.key.state, KeyState::Untested);
        assert_eq!(replaced.state_since, Some(at(5)));
        assert!(replaced.key.pauses.is_empty());
        assert!(!replaced.key.enabled, "settings belong to the name");
        assert_eq!(replaced.key.tier, Tier::Free);
    }

    #[test]
    fn a_state_keeps_the_moment_it_began() {
        let store = store();
        let value = Secret::new("a");
        store.seen("K", &value, at(1)).unwrap();
        store.learn("K", &KeyChange::Works, at(2)).unwrap();
        store.learn("K", &KeyChange::Works, at(3)).unwrap();
        let found = store.seen("K", &value, at(4)).unwrap();
        assert_eq!(found.key.state, KeyState::Working);
        assert_eq!(found.state_since, Some(at(2)));
        assert_eq!(found.last_ok_at, Some(at(3)));
    }

    #[test]
    fn a_whole_key_and_one_model_rest_separately_and_the_newest_time_counts() {
        let store = store();
        let value = Secret::new("a");
        store.seen("K", &value, at(1)).unwrap();
        for (model, hour) in [(None, 5), (Some("m"), 6), (Some("m"), 7)] {
            let pause = Pause {
                model: model.map(str::to_string),
                until: at(hour),
            };
            store.learn("K", &KeyChange::Rests(pause), at(2)).unwrap();
        }
        let pauses = store.seen("K", &value, at(3)).unwrap().key.pauses;
        let found: Vec<_> = pauses
            .iter()
            .map(|p| (p.model.as_deref(), p.until))
            .collect();
        assert_eq!(found, [(None, at(5)), (Some("m"), at(7))]);
    }

    #[test]
    fn asking_to_retry_clears_a_rejection_and_the_pauses() {
        let store = store();
        let value = Secret::new("a");
        store.seen("K", &value, at(1)).unwrap();
        let pause = Pause {
            model: None,
            until: at(9),
        };
        store.learn("K", &KeyChange::Rests(pause), at(2)).unwrap();
        store.learn("K", &KeyChange::Rejected, at(2)).unwrap();
        store.retry("K", at(3)).unwrap();
        let found = store.seen("K", &value, at(4)).unwrap();
        assert_eq!(found.key, Key::new("K", Tier::Unknown));
    }

    #[test]
    fn settings_change_only_what_is_given_and_an_empty_label_removes_it() {
        let store = store();
        store.seen("K", &Secret::new("a"), at(1)).unwrap();
        let first = KeySettings {
            position: Some(3),
            account: Some("one@example.com".into()),
            reserved_for: Some(vec!["videos".into()]),
            ..Default::default()
        };
        let found = store.update("K", &first).unwrap();
        assert_eq!(found.account.as_deref(), Some("one@example.com"));
        let no_label = KeySettings {
            account: Some(String::new()),
            ..Default::default()
        };
        let found = store.update("K", &no_label).unwrap();
        assert_eq!(found.account, None);
        assert_eq!(found.position, Some(3));
        assert_eq!(found.key.reserved_for, ["videos"]);
        assert!(found.key.enabled);
        assert!(store.update("NOT_SEEN", &no_label).is_err());
    }

    #[test]
    fn a_damaged_reservation_is_an_error_and_not_an_open_key() {
        let store = store();
        let value = Secret::new("a");
        store.seen("K", &value, at(1)).unwrap();
        lock(&store.conn)
            .unwrap()
            .execute("UPDATE llm_keys SET reserved_for = 'videos'", [])
            .unwrap();
        assert!(store.seen("K", &value, at(2)).is_err());
    }

    #[test]
    fn the_value_is_not_in_the_database() {
        let store = store();
        store
            .seen("K", &Secret::new("planted-value"), at(1))
            .unwrap();
        let conn = lock(&store.conn).unwrap();
        let row: String = conn
            .query_row(
                "SELECT name || state || salt || fingerprint FROM llm_keys",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!row.contains("planted-value"));
    }
}

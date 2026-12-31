//! SQLite schema creation and migration.
//!
//! Creates all tables needed by the memory substrate on first boot.

use rusqlite::Connection;

/// Current schema version.
const SCHEMA_VERSION: u32 = 21;

/// Run all migrations to bring the database up to date.
pub fn run_migrations(conn: &Connection) -> Result<(), rusqlite::Error> {
    let current_version = get_schema_version(conn);

    // Refuse to boot if the database is newer than the code expects.
    // This prevents silent data loss from running old code against a
    // schema that may have incompatible column/table changes.
    if current_version > SCHEMA_VERSION {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(1), // SQLITE_ERROR
            Some(format!(
                "Database schema version ({current_version}) is ahead of the expected version ({SCHEMA_VERSION}). \
                 Downgrade is not supported. Please upgrade T3rnel or restore a compatible backup."
            )),
        ));
    }

    if current_version < 1 {
        migrate_v1(conn)?;
    }

    if current_version < 2 {
        migrate_v2(conn)?;
    }

    if current_version < 3 {
        migrate_v3(conn)?;
    }

    if current_version < 4 {
        migrate_v4(conn)?;
    }

    if current_version < 5 {
        migrate_v5(conn)?;
    }

    if current_version < 6 {
        migrate_v6(conn)?;
    }

    if current_version < 7 {
        migrate_v7(conn)?;
    }

    if current_version < 8 {
        migrate_v8(conn)?;
    }

    if current_version < 9 {
        migrate_v9(conn)?;
    }

    if current_version < 10 {
        migrate_v10(conn)?;
    }

    if current_version < 11 {
        migrate_v11(conn)?;
    }

    if current_version < 12 {
        migrate_v12(conn)?;
    }

    if current_version < 13 {
        migrate_v13(conn)?;
    }

    if current_version < 14 {
        migrate_v14(conn)?;
    }

    if current_version < 15 {
        crate::facade::migrate(conn)?;
    }

    if current_version < 16 {
        migrate_v16(conn)?;
    }

    if current_version < 17 {
        migrate_v17(conn)?;
    }

    if current_version < 18 {
        migrate_v18(conn)?;
    }

    if current_version < 19 {
        migrate_v19(conn)?;
    }

    if current_version < 20 {
        migrate_v20(conn)?;
    }

    if current_version < 21 {
        migrate_v21(conn)?;
    }

    set_schema_version(conn, SCHEMA_VERSION)?;
    Ok(())
}

/// Get the current schema version from the database.
fn get_schema_version(conn: &Connection) -> u32 {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap_or(0)
}

/// Check if a column exists in a table (SQLite has no ADD COLUMN IF NOT EXISTS).
fn column_exists(conn: &Connection, table: &str, column: &str) -> bool {
    let sql = format!("PRAGMA table_info({})", table);
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return false;
    };
    let names: Vec<String> = rows.filter_map(|r| r.ok()).collect();
    names.iter().any(|n| n == column)
}

/// Set the schema version in the database.
fn set_schema_version(conn: &Connection, version: u32) -> Result<(), rusqlite::Error> {
    conn.pragma_update(None, "user_version", version)
}

/// Version 1: Create all core tables.
fn migrate_v1(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        -- Agent registry
        CREATE TABLE IF NOT EXISTS agents (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            manifest BLOB NOT NULL,
            state TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        -- Session history
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            messages BLOB NOT NULL,
            context_window_tokens INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        -- Event log
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            source_agent TEXT NOT NULL,
            target TEXT NOT NULL,
            payload BLOB NOT NULL,
            timestamp TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_agent);

        -- Key-value store (per-agent)
        CREATE TABLE IF NOT EXISTS kv_store (
            agent_id TEXT NOT NULL,
            key TEXT NOT NULL,
            value BLOB NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (agent_id, key)
        );

        -- Task queue
        CREATE TABLE IF NOT EXISTS task_queue (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            task_type TEXT NOT NULL,
            payload BLOB NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            priority INTEGER NOT NULL DEFAULT 0,
            scheduled_at TEXT,
            created_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_task_status_priority ON task_queue(status, priority DESC);

        -- Semantic memories
        CREATE TABLE IF NOT EXISTS memories (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            content TEXT NOT NULL,
            source TEXT NOT NULL,
            scope TEXT NOT NULL DEFAULT 'episodic',
            confidence REAL NOT NULL DEFAULT 1.0,
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            accessed_at TEXT NOT NULL,
            access_count INTEGER NOT NULL DEFAULT 0,
            deleted INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_memories_agent ON memories(agent_id);
        CREATE INDEX IF NOT EXISTS idx_memories_scope ON memories(scope);

        -- Knowledge graph entities
        CREATE TABLE IF NOT EXISTS entities (
            id TEXT PRIMARY KEY,
            entity_type TEXT NOT NULL,
            name TEXT NOT NULL,
            properties TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        -- Knowledge graph relations
        CREATE TABLE IF NOT EXISTS relations (
            id TEXT PRIMARY KEY,
            source_entity TEXT NOT NULL,
            relation_type TEXT NOT NULL,
            target_entity TEXT NOT NULL,
            properties TEXT NOT NULL DEFAULT '{}',
            confidence REAL NOT NULL DEFAULT 1.0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_relations_source ON relations(source_entity);
        CREATE INDEX IF NOT EXISTS idx_relations_target ON relations(target_entity);
        CREATE INDEX IF NOT EXISTS idx_relations_type ON relations(relation_type);

        -- Migration tracking
        CREATE TABLE IF NOT EXISTS migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL,
            description TEXT
        );

        INSERT OR IGNORE INTO migrations (version, applied_at, description)
        VALUES (1, datetime('now'), 'Initial schema');
        ",
    )?;
    Ok(())
}

/// Version 2: Add collaboration columns to task_queue for agent task delegation.
fn migrate_v2(conn: &Connection) -> Result<(), rusqlite::Error> {
    // SQLite requires one ALTER TABLE per statement; check before adding
    let cols = [
        ("title", "TEXT DEFAULT ''"),
        ("description", "TEXT DEFAULT ''"),
        ("assigned_to", "TEXT DEFAULT ''"),
        ("created_by", "TEXT DEFAULT ''"),
        ("result", "TEXT DEFAULT ''"),
    ];
    for (name, typedef) in &cols {
        if !column_exists(conn, "task_queue", name) {
            conn.execute(
                &format!("ALTER TABLE task_queue ADD COLUMN {} {}", name, typedef),
                [],
            )?;
        }
    }

    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description) VALUES (2, datetime('now'), 'Add collaboration columns to task_queue')",
        [],
    )?;

    Ok(())
}

/// Version 3: Add embedding column to memories table for vector search.
fn migrate_v3(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !column_exists(conn, "memories", "embedding") {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN embedding BLOB DEFAULT NULL",
            [],
        )?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description) VALUES (3, datetime('now'), 'Add embedding column to memories')",
        [],
    )?;
    Ok(())
}

/// Version 4: Add usage_events table for cost tracking and metering.
fn migrate_v4(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS usage_events (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            model TEXT NOT NULL,
            input_tokens INTEGER NOT NULL DEFAULT 0,
            output_tokens INTEGER NOT NULL DEFAULT 0,
            cost_usd REAL NOT NULL DEFAULT 0.0,
            tool_calls INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_usage_agent_time ON usage_events(agent_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_usage_timestamp ON usage_events(timestamp);

        INSERT OR IGNORE INTO migrations (version, applied_at, description)
        VALUES (4, datetime('now'), 'Add usage_events table for cost tracking');
        ",
    )?;
    Ok(())
}

/// Version 5: Add canonical_sessions table for cross-channel persistent memory.
fn migrate_v5(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS canonical_sessions (
            agent_id TEXT PRIMARY KEY,
            messages BLOB NOT NULL,
            compaction_cursor INTEGER NOT NULL DEFAULT 0,
            compacted_summary TEXT,
            updated_at TEXT NOT NULL
        );

        INSERT OR IGNORE INTO migrations (version, applied_at, description)
        VALUES (5, datetime('now'), 'Add canonical_sessions for cross-channel memory');
        ",
    )?;
    Ok(())
}

/// Version 6: Add label column to sessions table.
fn migrate_v6(conn: &Connection) -> Result<(), rusqlite::Error> {
    // Check if column already exists before ALTER (SQLite has no ADD COLUMN IF NOT EXISTS)
    if !column_exists(conn, "sessions", "label") {
        conn.execute("ALTER TABLE sessions ADD COLUMN label TEXT", [])?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description) VALUES (6, datetime('now'), 'Add label column to sessions for human-readable labels')",
        [],
    )?;
    Ok(())
}

/// Version 7: Add paired_devices table for device pairing persistence.
fn migrate_v7(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS paired_devices (
            device_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            platform TEXT NOT NULL,
            paired_at TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            push_token TEXT
        );

        INSERT OR IGNORE INTO migrations (version, applied_at, description)
        VALUES (7, datetime('now'), 'Add paired_devices table for device pairing');
        ",
    )?;
    Ok(())
}

/// Version 8: Add audit_entries table for persistent Merkle audit trail.
fn migrate_v8(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS audit_entries (
            seq INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            outcome TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_entries(agent_id);
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_entries(timestamp);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_entries(action);

        INSERT OR IGNORE INTO migrations (version, applied_at, description)
        VALUES (8, datetime('now'), 'Add audit_entries table for persistent Merkle audit trail');
        ",
    )?;
    Ok(())
}

/// Version 9: no schema changes.
fn migrate_v9(_conn: &Connection) -> Result<(), rusqlite::Error> {
    Ok(())
}

/// Version 10: Add biometric public keys to paired devices for rail signing.
fn migrate_v10(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !column_exists(conn, "paired_devices", "biometric_public_key") {
        conn.execute(
            "ALTER TABLE paired_devices ADD COLUMN biometric_public_key BLOB",
            [],
        )?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description) VALUES (10, datetime('now'), 'Add biometric public key to paired devices')",
        [],
    )?;
    Ok(())
}

/// Version 11: Add approvals table for persistent approval request storage.
fn migrate_v11(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            description TEXT NOT NULL,
            action_summary TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            requested_at TEXT NOT NULL,
            timeout_secs INTEGER NOT NULL DEFAULT 300,
            resolved INTEGER NOT NULL DEFAULT 0,
            decision TEXT,
            decided_at TEXT,
            decided_by TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_approvals_agent_id ON approvals(agent_id);
        CREATE INDEX IF NOT EXISTS idx_approvals_resolved ON approvals(resolved);
        ",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description) VALUES (11, datetime('now'), 'Add approvals table')",
        [],
    )?;
    Ok(())
}

/// Version 12: no schema changes.
fn migrate_v12(_conn: &Connection) -> Result<(), rusqlite::Error> {
    Ok(())
}

/// Version 13: Add durable team, task-progress, and encrypted A2A message storage.
fn migrate_v13(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS teams (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ('permanent', 'ephemeral')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            config_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_teams_kind ON teams(kind);

        CREATE TABLE IF NOT EXISTS team_members (
            team_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            role_tag TEXT NOT NULL DEFAULT '',
            joined_at TEXT NOT NULL,
            PRIMARY KEY (team_id, agent_id),
            FOREIGN KEY(team_id) REFERENCES teams(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_team_members_agent ON team_members(agent_id);

        CREATE TABLE IF NOT EXISTS team_tasks (
            id TEXT PRIMARY KEY,
            team_id TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('queued', 'in_progress', 'blocked', 'review', 'done', 'failed')),
            assignee_id TEXT,
            percent INTEGER NOT NULL DEFAULT 0,
            current_step INTEGER NOT NULL DEFAULT 0,
            total_steps INTEGER NOT NULL DEFAULT 1,
            blockers_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(team_id) REFERENCES teams(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_team_tasks_team_status ON team_tasks(team_id, status);
        CREATE INDEX IF NOT EXISTS idx_team_tasks_assignee ON team_tasks(assignee_id);

        CREATE TABLE IF NOT EXISTS a2a_messages (
            id TEXT PRIMARY KEY,
            team_id TEXT NOT NULL,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            msg_type TEXT NOT NULL,
            payload_ciphertext TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            sequence INTEGER NOT NULL,
            marker TEXT NOT NULL DEFAULT '',
            trace_id TEXT NOT NULL,
            task_id TEXT,
            FOREIGN KEY(team_id) REFERENCES teams(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_a2a_messages_team_sequence ON a2a_messages(team_id, sequence);
        CREATE INDEX IF NOT EXISTS idx_a2a_messages_team_timestamp ON a2a_messages(team_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_a2a_messages_marker ON a2a_messages(team_id, marker, msg_type);
        CREATE INDEX IF NOT EXISTS idx_a2a_messages_trace ON a2a_messages(trace_id);

        INSERT OR IGNORE INTO migrations (version, applied_at, description)
        VALUES (13, datetime('now'), 'Add durable teams tasks and encrypted A2A messages');
        ",
    )?;
    Ok(())
}

/// Version 14: Add team_id column to kv_store for team-scoped memory isolation.
fn migrate_v14(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !column_exists(conn, "kv_store", "team_id") {
        conn.execute(
            "ALTER TABLE kv_store ADD COLUMN team_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kv_store_team ON kv_store(team_id, key)",
            [],
        )?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description)
         VALUES (14, datetime('now'), 'Add team_id to kv_store for team-scoped memory')",
        [],
    )?;
    Ok(())
}

/// Version 16: permanent taint labels on memories (05-security §14.9/§14.10).
/// `taint` is a JSON array of data-class labels; consolidation and
/// summarisation must union — never drop — these labels.
fn migrate_v16(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !column_exists(conn, "memories", "taint") {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN taint TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description)
         VALUES (16, datetime('now'), 'Add taint labels column to memories')",
        [],
    )?;
    Ok(())
}

/// Version 17: per-message and compacted-summary taint labels
/// (05-security §14.9/§14.10). Labels are JSON arrays of data-class strings;
/// they union through compaction and can never be dropped by summarisation.
fn migrate_v17(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS session_message_taint (
            agent_id TEXT NOT NULL,
            message_key TEXT NOT NULL,
            taint TEXT NOT NULL DEFAULT '[]',
            PRIMARY KEY (agent_id, message_key)
        );
        ",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description)
         VALUES (17, datetime('now'), 'Add session_message_taint for compaction-proof taint labels')",
        [],
    )?;
    Ok(())
}

/// Version 18: re-chain the persistent audit ledger with SHA-512.
fn migrate_v18(conn: &Connection) -> Result<(), rusqlite::Error> {
    use sha2::{Digest, Sha256, Sha512};

    let transaction = conn.unchecked_transaction()?;
    let mut statement = transaction.prepare(
        "SELECT seq, timestamp, agent_id, action, detail, outcome, prev_hash, hash FROM audit_entries ORDER BY seq ASC",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
        ))
    })?;
    let mut entries = rows.collect::<Result<Vec<_>, _>>()?;
    drop(statement);

    let mut old_prev = "0".repeat(64);
    let mut new_prev = "0".repeat(128);
    for (seq, timestamp, agent, action, detail, outcome, prev_hash, hash) in &mut entries {
        let seq_text = seq.to_string();
        let prior_hash = hash.clone();
        let mut old_digest = Sha256::new();
        for part in [
            seq_text.as_bytes(),
            timestamp.as_bytes(),
            agent.as_bytes(),
            action.as_bytes(),
            detail.as_bytes(),
            outcome.as_bytes(),
            prev_hash.as_bytes(),
        ] {
            old_digest.update(part);
        }
        if *prev_hash != old_prev || hex::encode(old_digest.finalize()) != *hash {
            return Err(rusqlite::Error::InvalidQuery);
        }

        let mut new_digest = Sha512::new();
        for part in [
            seq_text.as_bytes(),
            timestamp.as_bytes(),
            agent.as_bytes(),
            action.as_bytes(),
            detail.as_bytes(),
            outcome.as_bytes(),
            new_prev.as_bytes(),
        ] {
            new_digest.update(part);
        }
        *prev_hash = new_prev.clone();
        *hash = hex::encode(new_digest.finalize());
        old_prev = prior_hash;
        new_prev = hash.clone();
    }

    for (seq, _, _, _, _, _, prev_hash, hash) in entries {
        transaction.execute(
            "UPDATE audit_entries SET prev_hash = ?1, hash = ?2 WHERE seq = ?3",
            rusqlite::params![prev_hash, hash, seq],
        )?;
    }
    transaction.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description) VALUES (18, datetime('now'), 'Re-chain persistent audit ledger with SHA-512')",
        [],
    )?;
    transaction.commit()
}

/// Version 19: record every AI call attempt (see `llm_calls`).
fn migrate_v19(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS llm_calls (
            id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            ts TEXT NOT NULL,
            caller_kind TEXT NOT NULL,
            caller_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            key_name TEXT,
            requested_model TEXT NOT NULL,
            model TEXT NOT NULL,
            served_model TEXT,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            input_tokens INTEGER,
            output_tokens INTEGER,
            cost_usd REAL,
            latency_ms INTEGER,
            error_class TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_llm_calls_ts ON llm_calls(ts);
        CREATE INDEX IF NOT EXISTS idx_llm_calls_request ON llm_calls(request_id);
        CREATE TABLE IF NOT EXISTS llm_call_days (
            day TEXT NOT NULL,
            caller_kind TEXT NOT NULL,
            caller_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            key_name TEXT NOT NULL,
            requested_model TEXT NOT NULL,
            model TEXT NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            calls INTEGER NOT NULL,
            input_tokens INTEGER,
            output_tokens INTEGER,
            cost_usd REAL,
            PRIMARY KEY (day, caller_kind, caller_id, provider, key_name, requested_model, model,
                         kind, status)
        );
        ",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description)
         VALUES (19, datetime('now'), 'Add llm_calls: one row per AI call attempt')",
        [],
    )?;
    Ok(())
}

/// Settings of AI keys and what real calls showed about them. No key values.
fn migrate_v20(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS llm_keys (
            name TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 1,
            position INTEGER,
            account TEXT,
            tier TEXT NOT NULL DEFAULT 'unknown',
            reserved_for TEXT NOT NULL DEFAULT '[]',
            state TEXT NOT NULL DEFAULT 'untested',
            state_since TEXT,
            last_ok_at TEXT,
            salt TEXT NOT NULL,
            fingerprint TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS llm_key_pauses (
            key_name TEXT NOT NULL REFERENCES llm_keys(name) ON DELETE CASCADE,
            model TEXT NOT NULL,
            until TEXT NOT NULL,
            PRIMARY KEY (key_name, model)
        );
        ",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description)
         VALUES (20, datetime('now'), 'Add llm_keys: settings and state of AI keys')",
        [],
    )?;
    Ok(())
}

/// Version 21: what was learned about a key belongs to the provider that showed it, because one key
/// name can serve several. Nothing wrote to these tables before, so there is nothing to carry over.
fn migrate_v21(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        ALTER TABLE llm_keys DROP COLUMN state;
        ALTER TABLE llm_keys DROP COLUMN state_since;
        ALTER TABLE llm_keys DROP COLUMN last_ok_at;
        CREATE TABLE llm_key_states (
            key_name TEXT NOT NULL REFERENCES llm_keys(name) ON DELETE CASCADE,
            provider TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'untested',
            state_since TEXT NOT NULL,
            last_ok_at TEXT,
            PRIMARY KEY (key_name, provider)
        );
        DROP TABLE llm_key_pauses;
        CREATE TABLE llm_key_pauses (
            key_name TEXT NOT NULL REFERENCES llm_keys(name) ON DELETE CASCADE,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            until TEXT NOT NULL,
            PRIMARY KEY (key_name, provider, model)
        );
        ",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO migrations (version, applied_at, description)
         VALUES (21, datetime('now'), 'Keep the state of AI keys per provider')",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn test_migration_creates_tables() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();

        // Verify tables exist
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();

        assert!(tables.contains(&"agents".to_string()));
        assert!(tables.contains(&"sessions".to_string()));
        assert!(tables.contains(&"kv_store".to_string()));
        assert!(tables.contains(&"memories".to_string()));
        assert!(tables.contains(&"entities".to_string()));
        assert!(tables.contains(&"relations".to_string()));
        assert!(tables.contains(&"approvals".to_string()));
        assert!(tables.contains(&"llm_calls".to_string()));
        assert!(tables.contains(&"llm_call_days".to_string()));
        assert!(tables.contains(&"teams".to_string()));
        assert!(tables.contains(&"team_members".to_string()));
        assert!(tables.contains(&"team_tasks".to_string()));
        assert!(tables.contains(&"a2a_messages".to_string()));
    }

    #[test]
    fn test_migration_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();
        run_migrations(&conn).unwrap(); // Should not error
    }

    #[test]
    fn audit_ledger_migration_rechains_existing_records_with_sha512() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL);
             CREATE TABLE audit_entries (
                 seq INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, agent_id TEXT NOT NULL,
                 action TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL,
                 prev_hash TEXT NOT NULL, hash TEXT NOT NULL
             );",
        )
        .unwrap();
        let fields = [
            "0",
            "2026-12-01T00:00:00Z",
            "fixture",
            "ToolInvoke",
            "detail",
            "ok",
        ];
        let mut old = Sha256::new();
        for field in fields {
            old.update(field.as_bytes());
        }
        old.update("0".repeat(64).as_bytes());
        conn.execute(
            "INSERT INTO audit_entries (seq, timestamp, agent_id, action, detail, outcome, prev_hash, hash) VALUES (0, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![fields[1], fields[2], fields[3], fields[4], fields[5], "0".repeat(64), hex::encode(old.finalize())],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 17).unwrap();

        run_migrations(&conn).unwrap();

        let (prev_hash, hash): (String, String) = conn
            .query_row(
                "SELECT prev_hash, hash FROM audit_entries WHERE seq = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(prev_hash, "0".repeat(128));
        assert_eq!(hash.len(), 128);
        assert_ne!(hash, "0".repeat(128));
    }

    #[test]
    fn test_migration_downgrade_refused() {
        let conn = Connection::open_in_memory().unwrap();
        // Simulate a future version by setting user_version ahead of SCHEMA_VERSION
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 5)
            .unwrap();

        let result = run_migrations(&conn);
        assert!(
            result.is_err(),
            "Boot must hard-fail when DB schema is newer than code expects"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Downgrade is not supported"),
            "Error must name the problem clearly: {err}"
        );
    }
}

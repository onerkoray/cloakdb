//! Metadata store: one SQLite file in the data directory.
//!
//! Holds connections (URLs sealed by the vault), jobs, runs, run events and
//! an append-only audit log. Never holds rows from user databases.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS connections (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    url_sealed BLOB NOT NULL,
    url_hint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    source_id TEXT NOT NULL REFERENCES connections(id),
    destination_id TEXT NOT NULL REFERENCES connections(id),
    schema_name TEXT NOT NULL,
    policy TEXT NOT NULL,
    options TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    rows INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    result TEXT
);
CREATE INDEX IF NOT EXISTS runs_by_job ON runs(job_id, started_at);
CREATE TABLE IF NOT EXISTS run_events (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
";

pub struct Store {
    pub(crate) db: Connection,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    /// Host/database with credentials removed, for display.
    pub url_hint: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobRow {
    pub id: String,
    pub name: String,
    pub source_id: String,
    pub destination_id: String,
    pub schema_name: String,
    pub policy: String,
    pub options: Value,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunRow {
    pub id: String,
    pub job_id: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub rows: i64,
    pub error: Option<String>,
    pub result: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventRow {
    pub at: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub at: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

type Result<T> = std::result::Result<T, String>;

pub(crate) fn err(e: rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(f, Some(msg))
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            if msg.contains("UNIQUE") {
                "name is already in use".into()
            } else {
                format!("constraint violated: {msg}")
            }
        }
        other => other.to_string(),
    }
}

pub fn now() -> String {
    cloak_core::timestamp(std::time::SystemTime::now())
}

pub fn new_id() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("OS randomness");
    hex::encode(bytes)
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path).map_err(err)?;
        db.execute_batch(SCHEMA).map_err(err)?;
        migrate(&db)?;
        // A run interrupted by a restart can never finish.
        db.execute(
            "UPDATE runs SET status = 'failed', finished_at = ?1, error = 'server restarted during the run' WHERE status IN ('queued', 'running')",
            params![now()],
        )
        .map_err(err)?;
        Ok(Self { db })
    }

    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str) -> Result<()> {
        self.db
            .execute(
                "INSERT INTO audit VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now(), actor, action, target, detail],
            )
            .map(|_| ())
            .map_err(err)
    }

    pub fn audit_log(&self, limit: u32) -> Result<Vec<AuditRow>> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT at, actor, action, target, detail FROM audit ORDER BY rowid DESC LIMIT ?1",
            )
            .map_err(err)?;
        stmt.query_map(params![limit], |r| {
            Ok(AuditRow {
                at: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                detail: r.get(4)?,
            })
        })
        .map_err(err)?
        .collect::<std::result::Result<_, _>>()
        .map_err(err)
    }

    pub fn setting(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.db
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)
    }

    pub fn set_setting(&self, key: &str, value: &[u8]) -> Result<()> {
        self.db
            .execute("INSERT INTO settings VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![key, value])
            .map(|_| ())
            .map_err(err)
    }

    /* ----- connections ----- */

    pub fn connections(&self) -> Result<Vec<ConnectionRow>> {
        let mut stmt = self.db.prepare("SELECT id, name, kind, url_hint, created_at, updated_at FROM connections ORDER BY name").map_err(err)?;
        stmt.query_map([], connection_row)
            .map_err(err)?
            .collect::<std::result::Result<_, _>>()
            .map_err(err)
    }

    pub fn connection(&self, id: &str) -> Result<Option<ConnectionRow>> {
        self.db
            .query_row("SELECT id, name, kind, url_hint, created_at, updated_at FROM connections WHERE id = ?1", params![id], connection_row)
            .optional()
            .map_err(err)
    }

    pub fn connection_url_sealed(&self, id: &str) -> Result<Option<Vec<u8>>> {
        self.db
            .query_row(
                "SELECT url_sealed FROM connections WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)
    }

    pub fn insert_connection(
        &self,
        name: &str,
        kind: &str,
        sealed: &[u8],
        hint: &str,
    ) -> Result<String> {
        let id = new_id();
        let at = now();
        self.db
            .execute(
                "INSERT INTO connections VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![id, name, kind, sealed, hint, at],
            )
            .map_err(err)?;
        Ok(id)
    }

    pub fn update_connection(
        &self,
        id: &str,
        name: &str,
        sealed: Option<&[u8]>,
        hint: Option<&str>,
    ) -> Result<bool> {
        let changed = match (sealed, hint) {
            (Some(sealed), Some(hint)) => self.db.execute(
                "UPDATE connections SET name = ?2, url_sealed = ?3, url_hint = ?4, updated_at = ?5 WHERE id = ?1",
                params![id, name, sealed, hint, now()],
            ),
            _ => self.db.execute("UPDATE connections SET name = ?2, updated_at = ?3 WHERE id = ?1", params![id, name, now()]),
        }
        .map_err(err)?;
        Ok(changed == 1)
    }

    pub fn delete_connection(&self, id: &str) -> Result<bool> {
        let used: i64 = self
            .db
            .query_row(
                "SELECT count(*) FROM jobs WHERE source_id = ?1 OR destination_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .map_err(err)?;
        if used > 0 {
            return Err("connection is used by a job; delete or change the job first".into());
        }
        Ok(self
            .db
            .execute("DELETE FROM connections WHERE id = ?1", params![id])
            .map_err(err)?
            == 1)
    }

    /* ----- jobs ----- */

    pub fn jobs(&self) -> Result<Vec<JobRow>> {
        let mut stmt = self
            .db
            .prepare(&format!("{JOB_SELECT} ORDER BY name"))
            .map_err(err)?;
        stmt.query_map([], job_row)
            .map_err(err)?
            .collect::<std::result::Result<_, _>>()
            .map_err(err)
    }

    pub fn job(&self, id: &str) -> Result<Option<JobRow>> {
        self.db
            .query_row(&format!("{JOB_SELECT} WHERE id = ?1"), params![id], job_row)
            .optional()
            .map_err(err)
    }

    pub fn insert_job(&self, job: &JobRow) -> Result<String> {
        let id = new_id();
        let at = now();
        self.db
            .execute(
                "INSERT INTO jobs (id, name, source_id, destination_id, schema_name, policy, options, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                params![
                    id,
                    job.name,
                    job.source_id,
                    job.destination_id,
                    job.schema_name,
                    job.policy,
                    job.options.to_string(),
                    at
                ],
            )
            .map_err(err)?;
        Ok(id)
    }

    pub fn update_job(&self, id: &str, job: &JobRow) -> Result<bool> {
        Ok(self
            .db
            .execute(
                "UPDATE jobs SET name = ?2, source_id = ?3, destination_id = ?4, schema_name = ?5, policy = ?6, options = ?7, updated_at = ?8 WHERE id = ?1",
                params![id, job.name, job.source_id, job.destination_id, job.schema_name, job.policy, job.options.to_string(), now()],
            )
            .map_err(err)?
            == 1)
    }

    /// The source catalog as of the job's last committed run.
    pub fn source_snapshot(&self, job_id: &str) -> Result<Option<String>> {
        self.db
            .query_row(
                "SELECT source_catalog FROM jobs WHERE id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(err)
    }

    pub fn set_source_snapshot(&self, job_id: &str, catalog: &str) -> Result<()> {
        self.db
            .execute(
                "UPDATE jobs SET source_catalog = ?2 WHERE id = ?1",
                params![job_id, catalog],
            )
            .map_err(err)?;
        Ok(())
    }

    pub fn delete_job(&self, id: &str) -> Result<bool> {
        let running: i64 = self
            .db
            .query_row(
                "SELECT count(*) FROM runs WHERE job_id = ?1 AND status IN ('queued', 'running')",
                params![id],
                |r| r.get(0),
            )
            .map_err(err)?;
        if running > 0 {
            return Err("the job is running; cancel the run first".into());
        }
        Ok(self
            .db
            .execute("DELETE FROM jobs WHERE id = ?1", params![id])
            .map_err(err)?
            == 1)
    }

    /* ----- runs ----- */

    pub fn insert_run(&self, job_id: &str) -> Result<String> {
        let id = new_id();
        self.db
            .execute(
                "INSERT INTO runs (id, job_id, status, started_at) VALUES (?1, ?2, 'running', ?3)",
                params![id, job_id, now()],
            )
            .map_err(err)?;
        Ok(id)
    }

    pub fn finish_run(
        &self,
        id: &str,
        status: &str,
        rows: i64,
        error: Option<&str>,
        result: Option<&Value>,
    ) -> Result<()> {
        self.db
            .execute(
                "UPDATE runs SET status = ?2, finished_at = ?3, rows = ?4, error = ?5, result = ?6 WHERE id = ?1",
                params![id, status, now(), rows, error, result.map(Value::to_string)],
            )
            .map(|_| ())
            .map_err(err)
    }

    pub fn set_run_rows(&self, id: &str, rows: i64) -> Result<()> {
        self.db
            .execute("UPDATE runs SET rows = ?2 WHERE id = ?1", params![id, rows])
            .map(|_| ())
            .map_err(err)
    }

    pub fn runs(&self, job_id: Option<&str>, limit: u32) -> Result<Vec<RunRow>> {
        let mut stmt = self
            .db
            .prepare(&format!("{RUN_SELECT} WHERE (?1 IS NULL OR job_id = ?1) ORDER BY started_at DESC, rowid DESC LIMIT ?2"))
            .map_err(err)?;
        stmt.query_map(params![job_id, limit], run_row)
            .map_err(err)?
            .collect::<std::result::Result<_, _>>()
            .map_err(err)
    }

    pub fn run(&self, id: &str) -> Result<Option<RunRow>> {
        self.db
            .query_row(&format!("{RUN_SELECT} WHERE id = ?1"), params![id], run_row)
            .optional()
            .map_err(err)
    }

    pub fn event(&self, run_id: &str, level: &str, message: &str) -> Result<()> {
        self.db
            .execute(
                "INSERT INTO run_events VALUES (?1, ?2, ?3, ?4)",
                params![run_id, now(), level, message],
            )
            .map(|_| ())
            .map_err(err)
    }

    pub fn events(&self, run_id: &str) -> Result<Vec<EventRow>> {
        let mut stmt = self
            .db
            .prepare("SELECT at, level, message FROM run_events WHERE run_id = ?1 ORDER BY rowid")
            .map_err(err)?;
        stmt.query_map(params![run_id], |r| {
            Ok(EventRow {
                at: r.get(0)?,
                level: r.get(1)?,
                message: r.get(2)?,
            })
        })
        .map_err(err)?
        .collect::<std::result::Result<_, _>>()
        .map_err(err)
    }
}

const JOB_SELECT: &str = "SELECT id, name, source_id, destination_id, schema_name, policy, options, created_at, updated_at FROM jobs";
const RUN_SELECT: &str =
    "SELECT id, job_id, status, started_at, finished_at, rows, error, result FROM runs";

fn connection_row(r: &rusqlite::Row) -> rusqlite::Result<ConnectionRow> {
    Ok(ConnectionRow {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        url_hint: r.get(3)?,
        created_at: r.get(4)?,
        updated_at: r.get(5)?,
    })
}

/// Brings an older database up to date: columns added to `jobs` after 0.3.0.
fn migrate(db: &Connection) -> Result<()> {
    for column in [
        "source_catalog",
        "updated_by",
        "approved_hash",
        "approved_by",
        "approved_at",
        "approved_snapshot",
        "rejected_by",
        "rejected_note",
    ] {
        let present = db
            .prepare("SELECT 1 FROM pragma_table_info('jobs') WHERE name = ?1")
            .and_then(|mut stmt| stmt.exists([column]))
            .map_err(err)?;
        if !present {
            db.execute_batch(&format!("ALTER TABLE jobs ADD COLUMN {column} TEXT"))
                .map_err(err)?;
        }
    }
    Ok(())
}

fn job_row(r: &rusqlite::Row) -> rusqlite::Result<JobRow> {
    let options: String = r.get(6)?;
    Ok(JobRow {
        id: r.get(0)?,
        name: r.get(1)?,
        source_id: r.get(2)?,
        destination_id: r.get(3)?,
        schema_name: r.get(4)?,
        policy: r.get(5)?,
        options: serde_json::from_str(&options).unwrap_or(Value::Null),
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<RunRow> {
    let result: Option<String> = r.get(7)?;
    Ok(RunRow {
        id: r.get(0)?,
        job_id: r.get(1)?,
        status: r.get(2)?,
        started_at: r.get(3)?,
        finished_at: r.get(4)?,
        rows: r.get(5)?,
        error: r.get(6)?,
        result: result.and_then(|t| serde_json::from_str(&t).ok()),
    })
}

//! Change approval for jobs (four eyes).
//!
//! When the `approval_required` setting is on, a job runs (by hand or on
//! schedule) only while its current version is approved. A version is the
//! job's source, destination, schema, policy and options except the
//! schedule; any change to them needs a new approval. The approver must not
//! be the person who made the last change.

use crate::App;
use crate::auth::Actor;
use crate::store::{JobRow, Store, err, now};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// What an approval covers, and its digest.
pub fn fingerprint(job: &JobRow) -> (String, Value) {
    let mut options = job.options.clone();
    if let Some(map) = options.as_object_mut() {
        map.remove("schedule");
    }
    let snapshot = json!({
        "source_id": job.source_id,
        "destination_id": job.destination_id,
        "schema_name": job.schema_name,
        "policy": job.policy,
        "options": options,
    });
    // serde_json maps are ordered by key, so the text is canonical.
    let hash = blake3::hash(snapshot.to_string().as_bytes())
        .to_hex()
        .to_string();
    (hash, snapshot)
}

#[derive(Debug, Default)]
pub struct ApprovalRow {
    pub updated_by: Option<String>,
    pub approved_hash: Option<String>,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub approved_snapshot: Option<String>,
    pub rejected_by: Option<String>,
    pub rejected_note: Option<String>,
}

impl Store {
    pub fn approval_required(&self) -> bool {
        self.setting("approval_required")
            .ok()
            .flatten()
            .is_some_and(|v| v == b"1")
    }

    pub fn approval(&self, job_id: &str) -> Result<ApprovalRow, String> {
        self.db
            .query_row(
                "SELECT updated_by, approved_hash, approved_by, approved_at, approved_snapshot, rejected_by, rejected_note
                 FROM jobs WHERE id = ?1",
                params![job_id],
                |r| {
                    Ok(ApprovalRow {
                        updated_by: r.get(0)?,
                        approved_hash: r.get(1)?,
                        approved_by: r.get(2)?,
                        approved_at: r.get(3)?,
                        approved_snapshot: r.get(4)?,
                        rejected_by: r.get(5)?,
                        rejected_note: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(err)
            .map(Option::unwrap_or_default)
    }

    /// Records who changed the approved content of a job; clears any
    /// rejection, which was about the previous version.
    pub fn job_changed_by(&self, job_id: &str, name: &str) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE jobs SET updated_by = ?2, rejected_by = NULL, rejected_note = NULL WHERE id = ?1",
                params![job_id, name],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn approve(&self, job_id: &str, hash: &str, snapshot: &str, by: &str) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE jobs SET approved_hash = ?2, approved_snapshot = ?3, approved_by = ?4, approved_at = ?5,
                 rejected_by = NULL, rejected_note = NULL WHERE id = ?1",
                params![job_id, hash, snapshot, by, now()],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn reject(&self, job_id: &str, by: &str, note: &str) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE jobs SET rejected_by = ?2, rejected_note = ?3 WHERE id = ?1",
                params![job_id, by, note],
            )
            .map(|_| ())
            .map_err(err)
    }
}

/// The approval part of a job's API representation.
pub fn view(store: &Store, job: &JobRow) -> Value {
    let required = store.approval_required();
    let row = store.approval(&job.id).unwrap_or_default();
    let (hash, _) = fingerprint(job);
    let approved = row.approved_hash.as_deref() == Some(hash.as_str());
    let state = match (required, approved) {
        (false, _) => "not_required",
        (true, true) => "approved",
        (true, false) => "pending",
    };
    json!({
        "required": required,
        "state": state,
        "hash": hash,
        "updated_by": row.updated_by,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at,
        "approved_is_current": approved,
        "approved_snapshot": row.approved_snapshot.and_then(|t| serde_json::from_str::<Value>(&t).ok()),
        "rejected_by": row.rejected_by,
        "rejected_note": row.rejected_note,
    })
}

/// `Err` with the reason when the job may not run now.
pub fn check_runnable(store: &Store, job: &JobRow) -> Result<(), String> {
    if !store.approval_required() {
        return Ok(());
    }
    let (hash, _) = fingerprint(job);
    if store.approval(&job.id)?.approved_hash.as_deref() == Some(hash.as_str()) {
        Ok(())
    } else {
        Err("the job's current version is not approved".into())
    }
}

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn fail(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": message.into() })))
}

fn store(app: &App) -> std::sync::MutexGuard<'_, Store> {
    app.store.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/jobs/{id}/approve", post(approve))
        .route("/api/jobs/{id}/reject", post(reject))
}

async fn get_settings(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(
        json!({ "approval_required": store(&app).approval_required() }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    approval_required: bool,
}

async fn put_settings(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<Settings>,
) -> ApiResult {
    let store = store(&app);
    store
        .set_setting(
            "approval_required",
            if input.approval_required { b"1" } else { b"0" },
        )
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = store.audit(
        &actor.name,
        "settings.update",
        "approval_required",
        if input.approval_required { "on" } else { "off" },
    );
    Ok(Json(
        json!({ "approval_required": input.approval_required }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveInput {
    /// The version the approver reviewed; refused if the job changed since.
    hash: String,
}

async fn approve(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<ApproveInput>,
) -> ApiResult {
    let store = store(&app);
    let job = store
        .job(&id)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "job not found"))?;
    let (hash, snapshot) = fingerprint(&job);
    if input.hash != hash {
        return Err(fail(
            StatusCode::CONFLICT,
            "the job changed while you were reviewing it; reload and review again",
        ));
    }
    let row = store
        .approval(&id)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if row.updated_by.as_deref() == Some(actor.name.as_str()) {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "you made the last change to this job; someone else must approve it",
        ));
    }
    store
        .approve(&id, &hash, &snapshot.to_string(), &actor.name)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = store.audit(&actor.name, "job.approve", &job.name, &hash);
    Ok(Json(json!({ "approval": view(&store, &job) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectInput {
    note: String,
}

async fn reject(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<RejectInput>,
) -> ApiResult {
    let note = input.note.trim();
    if note.is_empty() || note.chars().count() > 500 {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "a rejection needs a note of 1 to 500 characters",
        ));
    }
    let store = store(&app);
    let job = store
        .job(&id)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "job not found"))?;
    store
        .reject(&id, &actor.name, note)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = store.audit(&actor.name, "job.reject", &job.name, note);
    Ok(Json(json!({ "approval": view(&store, &job) })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(policy: &str, options: Value) -> JobRow {
        JobRow {
            id: "j".into(),
            name: "n".into(),
            source_id: "s".into(),
            destination_id: "d".into(),
            schema_name: "public".into(),
            policy: policy.into(),
            options,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn schedule_changes_do_not_need_approval() {
        let a = fingerprint(&job("p", json!({ "truncate": true }))).0;
        let b = fingerprint(&job(
            "p",
            json!({ "truncate": true, "schedule": "0 2 * * *" }),
        ))
        .0;
        let c = fingerprint(&job("p", json!({ "truncate": false }))).0;
        let d = fingerprint(&job("p2", json!({ "truncate": true }))).0;
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }
}

//! REST API. JSON in, JSON out.

use crate::App;
use crate::approval;
use crate::auth::Actor;
use crate::engine::{self, Conn, Kind};
use crate::pg;
use crate::runner::{self, Endpoints, JobOptions, RunContext, RunHandle};
use crate::schedule::{self, Civil, Cron};
use crate::store::JobRow;
use crate::tls::{self, Endpoint};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use cloak_policy::{Catalog, Policy, RiskSettings, Rule};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

pub struct ApiError(StatusCode, String);

impl ApiError {
    pub(crate) fn text(&self) -> &str {
        &self.1
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message.into())
}

fn missing(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} not found"))
}

fn internal(message: String) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, message)
}

type ApiResult = Result<Json<Value>, ApiError>;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/info", get(info))
        .route("/api/transformers", get(transformers))
        .route(
            "/api/connections",
            get(list_connections).post(create_connection),
        )
        .route("/api/connections/test", post(test_url))
        .route(
            "/api/connections/{id}",
            get(get_connection)
                .put(update_connection)
                .delete(delete_connection),
        )
        .route("/api/connections/{id}/test", post(test_connection))
        .route("/api/connections/{id}/schemas", get(connection_schemas))
        .route("/api/connections/{id}/catalog", get(connection_catalog))
        .route("/api/jobs", get(list_jobs).post(create_job))
        .route("/api/jobs/draft", post(draft_policy))
        .route(
            "/api/jobs/{id}",
            get(get_job).put(update_job).delete(delete_job),
        )
        .route("/api/jobs/{id}/plan", post(plan_job))
        .route("/api/jobs/{id}/preview", post(preview_job))
        .route("/api/schedule/preview", get(schedule_preview))
        .route("/api/jobs/{id}/runs", post(start_run))
        .route("/api/runs", get(list_runs))
        .route("/api/runs/{id}", get(get_run))
        .route("/api/runs/{id}/events", get(run_events))
        .route("/api/runs/{id}/report", get(run_report))
        .route("/api/runs/{id}/cancel", post(cancel_run))
        .route("/api/policy/parse", post(parse_policy))
        .route("/api/policy/render", post(render_policy))
        .route("/api/audit", get(audit_log))
}

fn lock(app: &App) -> std::sync::MutexGuard<'_, crate::store::Store> {
    app.store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

async fn info(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "signing_public_key": app.signer.public_hex(),
    })))
}

async fn transformers() -> ApiResult {
    Ok(Json(crate::transformers::catalog()))
}

/* ----- connections ----- */

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionInput {
    name: String,
    #[serde(default)]
    url: Option<String>,
    /// PEM CA bundle; `None` keeps the stored one, an empty string removes it.
    #[serde(default)]
    ca_pem: Option<String>,
}

/// Checks an endpoint and returns its display hint.
fn endpoint_hint(endpoint: &Endpoint) -> Result<String, ApiError> {
    let hint = engine::url_hint(&endpoint.url).map_err(bad)?;
    if endpoint.ca_pem.is_none() {
        return Ok(hint);
    }
    tls::check_pem(endpoint.ca_pem.as_deref().unwrap_or_default()).map_err(bad)?;
    Ok(format!("{hint}, custom CA"))
}

fn valid_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(bad("name must be 1 to 80 printable characters"));
    }
    Ok(name)
}

async fn list_connections(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(json!(lock(&app).connections().map_err(internal)?)))
}

async fn get_connection(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(json!(
        lock(&app)
            .connection(&id)
            .map_err(internal)?
            .ok_or_else(|| missing("connection"))?
    )))
}

async fn create_connection(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<ConnectionInput>,
) -> ApiResult {
    let name = valid_name(&input.name)?;
    let url = input.url.ok_or_else(|| bad("url is required"))?;
    let endpoint = Endpoint::new(url, input.ca_pem);
    let hint = endpoint_hint(&endpoint)?;
    let sealed = app.vault.seal(&endpoint.to_stored());
    let store = lock(&app);
    let id = store
        .insert_connection(name, Kind::of(&endpoint.url).as_str(), &sealed, &hint)
        .map_err(bad)?;
    store
        .audit(&actor.name, "connection.create", name, &hint)
        .map_err(internal)?;
    Ok(Json(json!(store.connection(&id).map_err(internal)?)))
}

async fn update_connection(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<ConnectionInput>,
) -> ApiResult {
    let name = valid_name(&input.name)?;
    let url = input.url.filter(|u| !u.trim().is_empty());
    let sealed_hint = if url.is_some() || input.ca_pem.is_some() {
        let current = connection_endpoint(&app, &id)?;
        if let Some(new) = &url
            && Kind::of(new) != Kind::of(&current.url)
        {
            return Err(bad(
                "a connection cannot change database kind; add a new connection instead",
            ));
        }
        let endpoint = Endpoint::new(url.unwrap_or(current.url), input.ca_pem.or(current.ca_pem));
        let hint = endpoint_hint(&endpoint)?;
        Some((app.vault.seal(&endpoint.to_stored()), hint))
    } else {
        None
    };
    let store = lock(&app);
    let changed = store
        .update_connection(
            &id,
            name,
            sealed_hint.as_ref().map(|(s, _)| s.as_slice()),
            sealed_hint.as_ref().map(|(_, h)| h.as_str()),
        )
        .map_err(bad)?;
    if !changed {
        return Err(missing("connection"));
    }
    store
        .audit(
            &actor.name,
            "connection.update",
            name,
            if sealed_hint.is_some() {
                "endpoint changed"
            } else {
                "renamed"
            },
        )
        .map_err(internal)?;
    Ok(Json(json!(store.connection(&id).map_err(internal)?)))
}

async fn delete_connection(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult {
    let store = lock(&app);
    let conn = store
        .connection(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("connection"))?;
    store.delete_connection(&id).map_err(bad)?;
    store
        .audit(&actor.name, "connection.delete", &conn.name, &conn.url_hint)
        .map_err(internal)?;
    Ok(Json(json!({ "deleted": id })))
}

fn connection_endpoint(app: &App, id: &str) -> Result<Endpoint, ApiError> {
    let sealed = lock(app)
        .connection_url_sealed(id)
        .map_err(internal)?
        .ok_or_else(|| missing("connection"))?;
    let bytes = app.vault.open(&sealed).map_err(internal)?;
    Endpoint::from_stored(&bytes).map_err(internal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UrlInput {
    url: String,
    #[serde(default)]
    ca_pem: Option<String>,
}

async fn probe(endpoint: &Endpoint) -> Result<Value, ApiError> {
    let mut conn = Conn::connect(endpoint).await.map_err(bad)?;
    let version = conn.version().await.map_err(bad)?;
    let tls = conn.tls_version().await.map_err(bad)?;
    Ok(json!({ "ok": true, "server_version": version, "tls": tls }))
}

async fn test_url(Json(input): Json<UrlInput>) -> ApiResult {
    let endpoint = Endpoint::new(input.url, input.ca_pem);
    let hint = endpoint_hint(&endpoint)?;
    let mut result = probe(&endpoint).await?;
    result["endpoint"] = json!(hint);
    Ok(Json(result))
}

async fn test_connection(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(probe(&connection_endpoint(&app, &id)?).await?))
}

async fn connection_schemas(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    let mut conn = Conn::connect(&connection_endpoint(&app, &id)?)
        .await
        .map_err(bad)?;
    Ok(Json(json!(conn.schemas().await.map_err(bad)?)))
}

#[derive(Deserialize)]
struct SchemaQuery {
    schema: String,
}

async fn connection_catalog(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    Query(q): Query<SchemaQuery>,
) -> ApiResult {
    let mut conn = Conn::connect(&connection_endpoint(&app, &id)?)
        .await
        .map_err(bad)?;
    let text = conn.catalog_json(&q.schema).await.map_err(bad)?;
    Ok(Json(
        serde_json::from_str(&text).map_err(|e| internal(e.to_string()))?,
    ))
}

/* ----- jobs ----- */

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobInput {
    name: String,
    source_id: String,
    destination_id: String,
    schema_name: String,
    policy: String,
    #[serde(default)]
    options: Value,
}

fn validate_job(app: &App, input: JobInput) -> Result<JobRow, ApiError> {
    let name = valid_name(&input.name)?.to_owned();
    let generating = input.options.get("generate").is_some_and(|g| !g.is_null());
    if generating && input.source_id != input.destination_id {
        return Err(bad(
            "a generate job writes to one connection: source and destination must be the same",
        ));
    }
    if !generating && input.source_id == input.destination_id {
        return Err(bad("source and destination must be different connections"));
    }
    {
        let store = lock(app);
        let mut kinds = Vec::new();
        for id in [&input.source_id, &input.destination_id] {
            let conn = store
                .connection(id)
                .map_err(internal)?
                .ok_or_else(|| bad("unknown connection"))?;
            kinds.push(conn.kind);
        }
        if kinds[0] != kinds[1] {
            return Err(bad(
                "source and destination must be the same kind of database (both PostgreSQL or both MySQL)",
            ));
        }
    }
    let schema = input.schema_name.trim();
    if schema.is_empty()
        || !schema
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(bad("schema must be a lowercase identifier"));
    }
    let policy = Policy::parse(input.policy.as_bytes()).map_err(|e| bad(e.to_string()))?;
    if let Some(table) = policy
        .tables()
        .keys()
        .find(|t| !t.starts_with(&format!("{schema}.")))
    {
        return Err(bad(format!("{table} is not in schema {schema}")));
    }
    let options = if input.options.is_null() {
        json!({})
    } else {
        input.options
    };
    let parsed: JobOptions =
        serde_json::from_value(options.clone()).map_err(|e| bad(format!("options: {e}")))?;
    for (table, filter) in &parsed.filters {
        if !policy.tables().contains_key(table) {
            return Err(bad(format!(
                "filter for {table}, which is not in the policy"
            )));
        }
        if filter.contains(';') || filter.len() > 4000 {
            return Err(bad(format!(
                "filter for {table} must be a single condition without ';'"
            )));
        }
    }
    if let Some(generate) = &parsed.generate {
        let too_many = generate
            .rows
            .values()
            .chain(generate.default_rows.iter())
            .any(|n| *n > crate::generate::MAX_ROWS);
        if too_many {
            return Err(bad(format!(
                "generate: at most {} rows per table",
                crate::generate::MAX_ROWS
            )));
        }
        if let Some(t) = generate
            .rows
            .keys()
            .find(|t| !policy.tables().contains_key(*t))
        {
            return Err(bad(format!("generate: {t} is not in the policy")));
        }
    }
    if !matches!(
        parsed.risk_gate.as_deref(),
        None | Some("") | Some("high") | Some("medium")
    ) {
        return Err(bad("risk_gate must be high, medium or empty"));
    }
    if let Some(expr) = parsed.schedule.as_deref().filter(|e| !e.trim().is_empty()) {
        let cron: Cron = expr.parse().map_err(|e| bad(format!("schedule: {e}")))?;
        if cron
            .next_after(schedule::unix_minute_now(), app.utc_offset)
            .is_none()
        {
            return Err(bad("schedule: this expression never matches a real date"));
        }
    }
    Ok(JobRow {
        id: String::new(),
        name,
        source_id: input.source_id,
        destination_id: input.destination_id,
        schema_name: schema.to_owned(),
        policy: input.policy,
        options,
        created_at: String::new(),
        updated_at: String::new(),
    })
}

async fn list_jobs(State(app): State<Arc<App>>) -> ApiResult {
    let store = lock(&app);
    let jobs = store.jobs().map_err(internal)?;
    let now = schedule::unix_minute_now();
    let list: Vec<Value> = jobs
        .into_iter()
        .map(|job| {
            let next = job_schedule(&job)
                .and_then(|c| c.next_after(now, app.utc_offset))
                .map(|m| Civil::at(m, app.utc_offset).format(app.utc_offset));
            let mut value = job_json(&store, &job);
            value["next_run"] = json!(next);
            value
        })
        .collect();
    Ok(Json(json!(list)))
}

/// The job's schedule, when it has a valid one.
pub(crate) fn job_schedule(job: &JobRow) -> Option<Cron> {
    job.options
        .get("schedule")
        .and_then(Value::as_str)
        .filter(|e| !e.trim().is_empty())
        .and_then(|e| e.parse().ok())
}

#[derive(Deserialize)]
struct ScheduleQuery {
    expr: String,
}

/// The next five run times of an expression, for the job editor.
async fn schedule_preview(
    State(app): State<Arc<App>>,
    Query(q): Query<ScheduleQuery>,
) -> ApiResult {
    let cron: Cron = q.expr.parse().map_err(bad)?;
    let offset = app.utc_offset;
    let mut at = schedule::unix_minute_now();
    let mut next = Vec::new();
    while next.len() < 5 {
        let Some(m) = cron.next_after(at, offset) else {
            break;
        };
        next.push(Civil::at(m, offset).format(offset));
        at = m;
    }
    Ok(Json(
        json!({ "next": next, "utc_offset": schedule::format_offset(offset) }),
    ))
}

async fn get_job(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    let store = lock(&app);
    let job = store
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    Ok(Json(job_json(&store, &job)))
}

fn job_json(store: &crate::store::Store, job: &JobRow) -> Value {
    let mut value = json!(job);
    value["approval"] = approval::view(store, job);
    value
}

async fn create_job(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<JobInput>,
) -> ApiResult {
    let job = validate_job(&app, input)?;
    let store = lock(&app);
    let id = store.insert_job(&job).map_err(bad)?;
    store.job_changed_by(&id, &actor.name).map_err(internal)?;
    store
        .audit(
            &actor.name,
            "job.create",
            &job.name,
            &format!(
                "policy sha256 {}",
                cloak_crypto::audit::sha256_hex(job.policy.as_bytes())
            ),
        )
        .map_err(internal)?;
    let saved = store
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    Ok(Json(job_json(&store, &saved)))
}

async fn update_job(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<JobInput>,
) -> ApiResult {
    let job = validate_job(&app, input)?;
    let store = lock(&app);
    let before = store
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    if !store.update_job(&id, &job).map_err(bad)? {
        return Err(missing("job"));
    }
    let after = store
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    if approval::fingerprint(&before).0 != approval::fingerprint(&after).0 {
        store.job_changed_by(&id, &actor.name).map_err(internal)?;
    }
    store
        .audit(
            &actor.name,
            "job.update",
            &job.name,
            &format!(
                "policy sha256 {}",
                cloak_crypto::audit::sha256_hex(job.policy.as_bytes())
            ),
        )
        .map_err(internal)?;
    let saved = store
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    Ok(Json(job_json(&store, &saved)))
}

async fn delete_job(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult {
    let store = lock(&app);
    let job = store
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    store.delete_job(&id).map_err(bad)?;
    store
        .audit(&actor.name, "job.delete", &job.name, "")
        .map_err(internal)?;
    Ok(Json(json!({ "deleted": id })))
}

#[derive(Deserialize)]
struct DraftInput {
    source_id: String,
    schema_name: String,
}

async fn draft_policy(State(app): State<Arc<App>>, Json(input): Json<DraftInput>) -> ApiResult {
    let mut conn = Conn::connect(&connection_endpoint(&app, &input.source_id)?)
        .await
        .map_err(bad)?;
    let text = conn.catalog_json(&input.schema_name).await.map_err(bad)?;
    let catalog = Catalog::parse(text.as_bytes())
        .map_err(|e| bad(format!("schema {}: {e}", input.schema_name)))?;
    Ok(Json(json!({
        "policy": catalog.discover(),
        "catalog": serde_json::from_str::<Value>(&text).map_err(|e| internal(e.to_string()))?,
    })))
}

async fn plan_job(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    let job = lock(&app)
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    let policy = Policy::parse(job.policy.as_bytes()).map_err(|e| bad(e.to_string()))?;
    let mut conn = Conn::connect(&connection_endpoint(&app, &job.source_id)?)
        .await
        .map_err(bad)?;
    let text = conn.catalog_json(&job.schema_name).await.map_err(bad)?;
    let catalog = Catalog::parse(text.as_bytes()).map_err(|e| bad(e.to_string()))?;
    let report = catalog.plan(&policy);
    let order = pg::load_order(&policy, &catalog);

    // Destination fit and drift since the last committed run. A destination
    // that cannot be reached is reported, not fatal: the source plan still
    // stands on its own.
    let (destination, destination_error) =
        match destination_fit(&app, &job, &catalog, &policy).await {
            Ok(report) => (Some(report), None),
            Err(e) => (None, Some(e)),
        };
    let snapshot = lock(&app).source_snapshot(&id).map_err(internal)?;
    let changes = snapshot
        .as_deref()
        .and_then(|t| Catalog::parse(t.as_bytes()).ok())
        .map(|old| old.diff(&catalog));
    let destination_ready = destination
        .as_ref()
        .is_some_and(cloak_policy::Report::is_ready);
    Ok(Json(json!({
        "ready": report.is_ready() && order.is_ok() && destination_ready,
        "report": serde_json::to_value(&report).map_err(|e| internal(e.to_string()))?,
        "destination": destination,
        "destination_error": destination_error,
        "changes": changes,
        "has_snapshot": snapshot.is_some(),
        "load_order": order.as_ref().ok(),
        "order_error": order.err(),
        "catalog": serde_json::from_str::<Value>(&text).map_err(|e| internal(e.to_string()))?,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewInput {
    table: String,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// A few source rows after the saved policy. Never returns unmasked values.
async fn preview_job(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<PreviewInput>,
) -> ApiResult {
    let job = lock(&app)
        .job(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("job"))?;
    let policy = Policy::parse(job.policy.as_bytes()).map_err(|e| bad(e.to_string()))?;
    let endpoint = connection_endpoint(&app, &job.source_id)?;
    let filter = input
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|f| !f.is_empty());
    let preview = crate::preview::run(
        &endpoint,
        &job.schema_name,
        &policy,
        &input.table,
        filter,
        input.limit.unwrap_or(20),
    )
    .await
    .map_err(bad)?;
    lock(&app)
        .audit(&actor.name, "job.preview", &job.name, &input.table)
        .map_err(internal)?;
    Ok(Json(
        json!({ "columns": preview.columns, "rows": preview.rows }),
    ))
}

async fn destination_fit(
    app: &App,
    job: &JobRow,
    catalog: &Catalog,
    policy: &Policy,
) -> Result<cloak_policy::Report, String> {
    let endpoint = connection_endpoint(app, &job.destination_id).map_err(|e| e.1)?;
    let mut conn = Conn::connect(&endpoint).await?;
    let text = conn.catalog_json(&job.schema_name).await?;
    let destination = Catalog::parse(text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(catalog.check_destination(&destination, policy))
}

/* ----- runs ----- */

async fn start_run(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult {
    let run_id = launch(&app, &id, &actor.name)?;
    Ok(Json(json!({ "id": run_id })))
}

/// Starts a run of job `id` in the background and returns its id. Refuses
/// when the job already has a run in progress.
pub(crate) fn launch(app: &Arc<App>, id: &str, actor: &str) -> Result<String, ApiError> {
    let (job, ends, run_id) = {
        let store = lock(app);
        let job = store
            .job(id)
            .map_err(internal)?
            .ok_or_else(|| missing("job"))?;
        if store
            .runs(Some(id), 1)
            .map_err(internal)?
            .first()
            .is_some_and(|r| r.status == "running")
        {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "this job is already running".into(),
            ));
        }
        approval::check_runnable(&store, &job).map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
        let source = store
            .connection(&job.source_id)
            .map_err(internal)?
            .ok_or_else(|| missing("source connection"))?;
        let destination = store
            .connection(&job.destination_id)
            .map_err(internal)?
            .ok_or_else(|| missing("destination connection"))?;
        drop(store);
        let source_endpoint = connection_endpoint(app, &source.id)?;
        let destination_endpoint = connection_endpoint(app, &destination.id)?;
        let store = lock(app);
        let run_id = store.insert_run(id).map_err(internal)?;
        store
            .audit(actor, "run.start", &job.name, &run_id)
            .map_err(internal)?;
        drop(store);
        let ends = Endpoints {
            source: source_endpoint,
            source_name: source.name,
            source_hint: source.url_hint,
            destination: destination_endpoint,
            destination_name: destination.name,
            destination_hint: destination.url_hint,
        };
        (job, ends, run_id)
    };
    let handle = Arc::new(RunHandle {
        cancel: AtomicBool::new(false),
        rows: AtomicI64::new(0),
    });
    app.runs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(run_id.clone(), handle.clone());
    let ctx = RunContext {
        store: app.store.clone(),
        signer: app.signer.clone(),
        handle: handle.clone(),
        run_id: run_id.clone(),
    };
    let app2 = app.clone();
    let actor = actor.to_owned();
    let id2 = run_id.clone();
    tokio::spawn(async move {
        let result = runner::execute(&job, &ends, &ctx).await;
        let rows = handle.rows.load(Ordering::Relaxed);
        let store = lock(&app2);
        match result {
            Ok(attestation) => {
                let _ = store.finish_run(&id2, "succeeded", rows, None, Some(&attestation));
                let _ = store.audit(
                    &actor,
                    "run.succeeded",
                    &job.name,
                    &format!("{id2}: {rows} rows"),
                );
            }
            Err(error) => {
                let status = if handle.cancel.load(Ordering::Relaxed) {
                    "cancelled"
                } else {
                    "failed"
                };
                let _ = store.event(&id2, "error", &error);
                let _ = store.finish_run(&id2, status, rows, Some(&error), None);
                let _ = store.audit(&actor, &format!("run.{status}"), &job.name, &id2);
            }
        }
        drop(store);
        app2.runs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id2);
    });
    Ok(run_id)
}

#[derive(Deserialize)]
struct RunQuery {
    job_id: Option<String>,
    limit: Option<u32>,
}

async fn list_runs(State(app): State<Arc<App>>, Query(q): Query<RunQuery>) -> ApiResult {
    let mut runs = lock(&app)
        .runs(q.job_id.as_deref(), q.limit.unwrap_or(100).min(500))
        .map_err(internal)?;
    let live = app.runs.lock().unwrap_or_else(|p| p.into_inner());
    for run in &mut runs {
        if let Some(handle) = live.get(&run.id) {
            run.rows = handle.rows.load(Ordering::Relaxed);
        }
        run.result = None;
    }
    Ok(Json(json!(runs)))
}

async fn get_run(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    let mut run = lock(&app)
        .run(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("run"))?;
    if let Some(handle) = app.runs.lock().unwrap_or_else(|p| p.into_inner()).get(&id) {
        run.rows = handle.rows.load(Ordering::Relaxed);
    }
    Ok(Json(json!(run)))
}

/// The masking report of a committed run, as `{ filename, html }` so the UI
/// can save it through the authenticated API.
async fn run_report(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    let run = lock(&app)
        .run(&id)
        .map_err(internal)?
        .ok_or_else(|| missing("run"))?;
    let result = run
        .result
        .ok_or_else(|| bad("only a committed run has a report"))?;
    let html = crate::report::render(&result, &app.signer.public_hex()).map_err(internal)?;
    Ok(Json(
        json!({ "filename": format!("cloakdb-rapor-{id}.html"), "html": html }),
    ))
}

async fn run_events(State(app): State<Arc<App>>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(json!(lock(&app).events(&id).map_err(internal)?)))
}

async fn cancel_run(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult {
    {
        let live = app.runs.lock().unwrap_or_else(|p| p.into_inner());
        let handle = live.get(&id).ok_or_else(|| bad("the run is not active"))?;
        handle.cancel.store(true, Ordering::Relaxed);
    }
    let _ = lock(&app).audit(&actor.name, "run.cancel", &id, "");
    Ok(Json(json!({ "cancelling": id })))
}

/* ----- policy helpers for the editor ----- */

#[derive(Deserialize)]
struct PolicyText {
    policy: String,
}

async fn parse_policy(Json(input): Json<PolicyText>) -> ApiResult {
    let policy = Policy::parse(input.policy.as_bytes()).map_err(|e| bad(e.to_string()))?;
    Ok(Json(
        json!({ "tables": policy.tables(), "risk": policy.risk() }),
    ))
}

#[derive(Deserialize)]
struct PolicyParts {
    tables: BTreeMap<String, BTreeMap<String, Rule>>,
    #[serde(default)]
    risk: Option<RiskSettings>,
}

async fn render_policy(Json(input): Json<PolicyParts>) -> ApiResult {
    let text =
        Policy::render(&input.tables, input.risk.as_ref()).map_err(|e| bad(e.to_string()))?;
    Ok(Json(json!({ "policy": text })))
}

async fn audit_log(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(json!(lock(&app).audit_log(500).map_err(internal)?)))
}

//! Users, roles and sessions.
//!
//! * Passwords are Argon2id (19 MiB, 2 passes), stored as PHC strings.
//! * A login sets an `HttpOnly; SameSite=Strict` session cookie. The server
//!   keeps only a BLAKE3 digest of the session token, for 12 hours.
//! * Every `/api` route needs a role, decided in one table here
//!   ([`required`]) and enforced by the [`guard`] middleware before a
//!   handler runs. Unknown routes need `admin`.
//! * `CLOAK_SERVER_TOKEN`, when set, is a service credential for scripts and
//!   CI: `Authorization: Bearer …` acts as the `api` user with the admin role.
//! * The first user is created with a one-time setup code printed on the
//!   server console, so a fresh server cannot be claimed over the network.

use crate::App;
use crate::store::{Store, err, new_id, now};
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SESSION_COOKIE: &str = "cloak_session";
const SESSION_HOURS: i64 = 12;
const MIN_PASSWORD: usize = 12;
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Developer,
    Approver,
    Viewer,
}

impl Role {
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_value(json!(text))
            .map_err(|_| format!("role must be admin, developer, approver or viewer, not `{text}`"))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Developer => "developer",
            Role::Approver => "approver",
            Role::Viewer => "viewer",
        }
    }

    pub fn allows(self, need: Need) -> bool {
        match need {
            Need::Public | Need::Viewer => true,
            Need::Developer => matches!(self, Role::Admin | Role::Developer),
            Need::Approver => matches!(self, Role::Admin | Role::Approver),
            Need::Reviewer => self != Role::Viewer,
            Need::Admin => self == Role::Admin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Public,
    Viewer,
    Developer,
    Approver,
    /// Developer or approver (or admin): people who check what a job does.
    Reviewer,
    Admin,
}

/// Who is making a request. Handlers read it for audit entries and
/// separation-of-duty checks.
#[derive(Debug, Clone)]
pub struct Actor {
    pub name: String,
    pub role: Role,
}

/// The role a request needs. One place, deny by default.
pub fn required(method: &Method, path: &str) -> Need {
    let Some(rest) = path.strip_prefix("/api/") else {
        return Need::Public;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let get = method == Method::GET;
    match (parts.as_slice(), get) {
        (["info"], true) | (["setup"], _) => Need::Public,
        (["session"], false) if method == Method::POST => Need::Public,
        (["session"], _) | (["me"], true) | (["me", "password"], false) => Need::Viewer,
        (["users"] | ["users", _], _) => Need::Admin,
        (["settings"], true) => Need::Viewer,
        (["settings"], false) => Need::Admin,
        (["transformers"] | ["audit"] | ["schedule", "preview"], true) => Need::Viewer,
        (["policy", "parse" | "render"], false) => Need::Viewer,
        (["connections"] | ["connections", _], true) => Need::Viewer,
        (["connections", _, "test"], false) => Need::Developer,
        // Row-free metadata; the job editor shows column types to every role.
        (["connections", _, "schemas" | "catalog"], true) => Need::Viewer,
        (["jobs"] | ["jobs", _], true) => Need::Viewer,
        (["jobs"] | ["jobs", "draft"], false) if method == Method::POST => Need::Developer,
        (["jobs", _], false) => Need::Developer,
        (["jobs", _, "plan" | "runs"], false) => Need::Developer,
        (["jobs", _, "approve" | "reject"], false) => Need::Approver,
        (["jobs", _, "preview"], false) => Need::Reviewer,
        (["runs"] | ["runs", _] | ["runs", _, "events" | "report"], true) => Need::Viewer,
        (["runs", _, "cancel"], false) => Need::Developer,
        _ => Need::Admin,
    }
}

fn argon() -> Argon2<'static> {
    // OWASP's first Argon2id option: 19 MiB, 2 iterations, 1 lane.
    let params = Params::new(19 * 1024, 2, 1, None).unwrap_or_default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!(
            "password must be at least {MIN_PASSWORD} characters"
        ));
    }
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    argon()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

fn verify_password(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored)
        .map(|hash| argon().verify_password(password.as_bytes(), &hash).is_ok())
        .unwrap_or(false)
}

/// A password check for a missing user takes as long as a real one, so
/// response times do not reveal which names exist.
fn dummy_verify(password: &str) {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let stored =
        DUMMY.get_or_init(|| hash_password("dummy-password-for-timing").unwrap_or_default());
    let _ = verify_password(password, stored);
}

fn valid_user_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    let ok = (1..=40).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "api"
        && name != "scheduler";
    if ok {
        Ok(name)
    } else {
        Err(
            "user name: 1 to 40 letters, digits, '.', '_' or '-' (api and scheduler are reserved)"
                .into(),
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRow {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub disabled: bool,
    pub created_at: String,
}

fn user_row(r: &rusqlite::Row) -> rusqlite::Result<UserRow> {
    let role: String = r.get(2)?;
    Ok(UserRow {
        id: r.get(0)?,
        name: r.get(1)?,
        role: Role::parse(&role).unwrap_or(Role::Viewer),
        disabled: r.get::<_, i64>(3)? != 0,
        created_at: r.get(4)?,
    })
}

const USER_SELECT: &str = "SELECT id, name, role, disabled, created_at FROM users";

impl Store {
    pub fn user_count(&self) -> Result<i64, String> {
        self.db
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .map_err(err)
    }

    pub fn users(&self) -> Result<Vec<UserRow>, String> {
        let mut stmt = self
            .db
            .prepare(&format!("{USER_SELECT} ORDER BY name"))
            .map_err(err)?;
        stmt.query_map([], user_row)
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)
    }

    pub fn user(&self, id: &str) -> Result<Option<UserRow>, String> {
        self.db
            .query_row(
                &format!("{USER_SELECT} WHERE id = ?1"),
                params![id],
                user_row,
            )
            .optional()
            .map_err(err)
    }

    pub fn insert_user(&self, name: &str, role: Role, password: &str) -> Result<String, String> {
        let name = valid_user_name(name)?;
        let hash = hash_password(password)?;
        let id = new_id();
        self.db
            .execute(
                "INSERT INTO users (id, name, role, password_hash, disabled, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                params![id, name, role.as_str(), hash, now()],
            )
            .map_err(|e| {
                if e.to_string().contains("UNIQUE") {
                    format!("a user named {name} already exists")
                } else {
                    err(e)
                }
            })?;
        Ok(id)
    }

    fn active_admins(&self) -> Result<i64, String> {
        self.db
            .query_row(
                "SELECT count(*) FROM users WHERE role = 'admin' AND disabled = 0",
                [],
                |r| r.get(0),
            )
            .map_err(err)
    }

    /// Changes role, password or the disabled flag. Refuses to leave the
    /// server without an active admin.
    pub fn update_user(
        &self,
        id: &str,
        role: Option<Role>,
        password: Option<&str>,
        disabled: Option<bool>,
    ) -> Result<bool, String> {
        let Some(user) = self.user(id)? else {
            return Ok(false);
        };
        let demoted = user.role == Role::Admin
            && !user.disabled
            && (role.is_some_and(|r| r != Role::Admin) || disabled == Some(true));
        if demoted && self.active_admins()? <= 1 {
            return Err("this is the last active admin".into());
        }
        if let Some(role) = role {
            self.db
                .execute(
                    "UPDATE users SET role = ?2 WHERE id = ?1",
                    params![id, role.as_str()],
                )
                .map_err(err)?;
        }
        if let Some(password) = password {
            let hash = hash_password(password)?;
            self.db
                .execute(
                    "UPDATE users SET password_hash = ?2 WHERE id = ?1",
                    params![id, hash],
                )
                .map_err(err)?;
        }
        if let Some(disabled) = disabled {
            self.db
                .execute(
                    "UPDATE users SET disabled = ?2 WHERE id = ?1",
                    params![id, disabled as i64],
                )
                .map_err(err)?;
        }
        if password.is_some() || disabled == Some(true) || role.is_some() {
            self.db
                .execute("DELETE FROM sessions WHERE user_id = ?1", params![id])
                .map_err(err)?;
        }
        Ok(true)
    }

    pub fn delete_user(&self, id: &str) -> Result<bool, String> {
        let Some(user) = self.user(id)? else {
            return Ok(false);
        };
        if user.role == Role::Admin && !user.disabled && self.active_admins()? <= 1 {
            return Err("this is the last active admin".into());
        }
        self.db
            .execute("DELETE FROM sessions WHERE user_id = ?1", params![id])
            .map_err(err)?;
        self.db
            .execute("DELETE FROM users WHERE id = ?1", params![id])
            .map_err(err)
            .map(|n| n == 1)
    }

    /// (id, role, password hash) of an enabled user.
    fn credentials(&self, name: &str) -> Result<Option<(String, Role, String)>, String> {
        self.db
            .query_row(
                "SELECT id, role, password_hash FROM users WHERE name = ?1 AND disabled = 0",
                params![name],
                |r| Ok((r.get(0)?, r.get::<_, String>(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(err)
            .map(|row| {
                row.map(|(id, role, hash)| (id, Role::parse(&role).unwrap_or(Role::Viewer), hash))
            })
    }

    fn password_hash(&self, id: &str) -> Result<Option<String>, String> {
        self.db
            .query_row(
                "SELECT password_hash FROM users WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)
    }

    fn create_session(&self, user_id: &str) -> Result<String, String> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
        let token = hex::encode(raw);
        let expires = (std::time::SystemTime::now()
            + Duration::from_secs(SESSION_HOURS as u64 * 3600))
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
        self.db
            .execute(
                "DELETE FROM sessions WHERE expires_at < ?1",
                params![unix_now()],
            )
            .map_err(err)?;
        self.db
            .execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![digest(&token), user_id, now(), expires],
            )
            .map_err(err)?;
        Ok(token)
    }

    fn session_actor(&self, token: &str) -> Result<Option<(String, Actor)>, String> {
        self.db
            .query_row(
                "SELECT u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2 AND u.disabled = 0",
                params![digest(token), unix_now()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(err)
            .map(|row| {
                row.map(|(id, name, role)| {
                    (
                        id,
                        Actor {
                            name,
                            role: Role::parse(&role).unwrap_or(Role::Viewer),
                        },
                    )
                })
            })
    }

    fn end_session(&self, token: &str) -> Result<(), String> {
        self.db
            .execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![digest(token)],
            )
            .map(|_| ())
            .map_err(err)
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn digest(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

/// Login failures per user name; in memory, reset on restart.
#[derive(Default)]
pub struct Throttle(Mutex<HashMap<String, (u32, Instant)>>);

impl Throttle {
    fn locked(&self, name: &str) -> bool {
        let map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        map.get(name)
            .is_some_and(|(n, since)| *n >= MAX_FAILURES && since.elapsed() < LOCKOUT)
    }

    fn fail(&self, name: &str) {
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let entry = map.entry(name.to_owned()).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= LOCKOUT {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
    }

    fn clear(&self, name: &str) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(name);
    }
}

/// A one-time code for creating the first user, e.g. `K7QM-2XPA-9DTR`.
pub fn setup_code() -> Result<String, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
    let chars: Vec<char> = raw
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    Ok(chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-"))
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

fn deny(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Host check (DNS rebinding), origin check for writes (CSRF), then
/// authentication and the role table.
pub async fn guard(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let name = host.rsplit_once(':').map_or(host, |(n, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            n
        } else {
            host
        }
    });
    let local = matches!(name, "localhost" | "127.0.0.1" | "[::1]");
    if !local
        && !app
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name))
    {
        return (StatusCode::MISDIRECTED_REQUEST, "unexpected Host header").into_response();
    }
    let method = request.method().clone();
    if method != Method::GET
        && method != Method::HEAD
        && let Some(origin) = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok())
    {
        let same = origin
            .split_once("://")
            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(host));
        if !same {
            return deny(StatusCode::FORBIDDEN, "cross-origin request refused");
        }
    }
    let path = request.uri().path().to_owned();
    let need = required(&method, &path);
    if need == Need::Public {
        return next.run(request).await;
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    let actor = match (bearer, &app.token) {
        (Some(given), Some(token)) => {
            // Equal-length digests: the comparison does not leak the token.
            if blake3::hash(given.as_bytes()) == blake3::hash(token.as_bytes()) {
                Some(Actor {
                    name: "api".into(),
                    role: Role::Admin,
                })
            } else {
                None
            }
        }
        (Some(_), None) => None,
        (None, _) => cookie(&headers, SESSION_COOKIE).and_then(|token| {
            app.store
                .lock()
                .ok()
                .and_then(|s| s.session_actor(&token).ok().flatten())
                .map(|(_, actor)| actor)
        }),
    };
    let Some(actor) = actor else {
        return deny(StatusCode::UNAUTHORIZED, "login required");
    };
    if !actor.role.allows(need) {
        return deny(StatusCode::FORBIDDEN, "your role does not allow this");
    }
    request.extensions_mut().insert(actor);
    next.run(request).await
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
        .route("/api/setup", get(setup_state).post(setup))
        .route("/api/session", post(login).delete(logout))
        .route("/api/me", get(me))
        .route("/api/me/password", put(change_own_password))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{id}", put(update_user).delete(delete_user))
}

async fn setup_state(State(app): State<Arc<App>>) -> ApiResult {
    let needed = store(&app)
        .user_count()
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        == 0;
    Ok(Json(json!({ "needed": needed })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupInput {
    code: String,
    name: String,
    password: String,
}

/// Creates the first admin, once, with the code from the server console.
async fn setup(State(app): State<Arc<App>>, Json(input): Json<SetupInput>) -> Response {
    let mut code = app.setup_code.lock().unwrap_or_else(|p| p.into_inner());
    let store = store(&app);
    if store.user_count().unwrap_or(1) > 0 {
        return deny(StatusCode::CONFLICT, "setup is already done");
    }
    let given = input.code.trim().to_ascii_uppercase();
    let matches = code
        .as_deref()
        .is_some_and(|c| blake3::hash(c.as_bytes()) == blake3::hash(given.as_bytes()));
    if !matches {
        return deny(StatusCode::FORBIDDEN, "wrong setup code");
    }
    let id = match store.insert_user(&input.name, Role::Admin, &input.password) {
        Ok(id) => id,
        Err(e) => return deny(StatusCode::BAD_REQUEST, &e),
    };
    *code = None;
    let _ = store.audit(
        input.name.trim(),
        "user.setup",
        input.name.trim(),
        "first admin",
    );
    session_response(&store, &id, &app)
}

fn session_response(store: &Store, user_id: &str, app: &App) -> Response {
    let token = match store.create_session(user_id) {
        Ok(t) => t,
        Err(e) => return deny(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let user = store.user(user_id).ok().flatten();
    let secure = if app.secure_cookies { "; Secure" } else { "" };
    let value = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
        SESSION_HOURS * 3600
    );
    let mut response = Json(json!({ "user": user })).into_response();
    if let Ok(v) = HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    name: String,
    password: String,
}

async fn login(State(app): State<Arc<App>>, Json(input): Json<LoginInput>) -> Response {
    let name = input.name.trim().to_owned();
    if app.throttle.locked(&name) {
        return deny(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts; try again in 15 minutes",
        );
    }
    let found = store(&app).credentials(&name);
    let user = match found {
        Ok(Some((id, _, hash))) if verify_password(&input.password, &hash) => id,
        Ok(found) => {
            if found.is_none() {
                dummy_verify(&input.password);
            }
            app.throttle.fail(&name);
            let _ = store(&app).audit(&name, "session.failed", &name, "");
            return deny(StatusCode::UNAUTHORIZED, "wrong user name or password");
        }
        Err(e) => return deny(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    app.throttle.clear(&name);
    let store = store(&app);
    let _ = store.audit(&name, "session.start", &name, "");
    session_response(&store, &user, &app)
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        let _ = store(&app).end_session(&token);
    }
    let mut response = Json(json!({ "ok": true })).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("cloak_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    response
}

async fn me(Extension(actor): Extension<Actor>) -> ApiResult {
    Ok(Json(json!({ "name": actor.name, "role": actor.role })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current: String,
    new: String,
}

async fn change_own_password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Extension(actor): Extension<Actor>,
    Json(input): Json<PasswordChange>,
) -> ApiResult {
    let token = cookie(&headers, SESSION_COOKIE).ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            "only a logged-in user can change a password",
        )
    })?;
    let store = store(&app);
    let (id, _) = store
        .session_actor(&token)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "login required"))?;
    let hash = store
        .password_hash(&id)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .unwrap_or_default();
    if !verify_password(&input.current, &hash) {
        return Err(fail(StatusCode::FORBIDDEN, "current password is wrong"));
    }
    store
        .update_user(&id, None, Some(&input.new), None)
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let _ = store.audit(&actor.name, "user.password", &actor.name, "own");
    Ok(Json(json!({ "ok": true, "relogin": true })))
}

async fn list_users(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(json!(store(&app).users().map_err(|e| fail(
        StatusCode::INTERNAL_SERVER_ERROR,
        e
    ))?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserInput {
    name: String,
    role: String,
    password: String,
}

async fn create_user(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<UserInput>,
) -> ApiResult {
    let role = Role::parse(&input.role).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let store = store(&app);
    let id = store
        .insert_user(&input.name, role, &input.password)
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let _ = store.audit(&actor.name, "user.create", input.name.trim(), role.as_str());
    Ok(Json(json!(store.user(&id).ok().flatten())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserUpdate {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
}

async fn update_user(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<UserUpdate>,
) -> ApiResult {
    let role = input
        .role
        .as_deref()
        .map(Role::parse)
        .transpose()
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let store = store(&app);
    let changed = store
        .update_user(&id, role, input.password.as_deref(), input.disabled)
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    if !changed {
        return Err(fail(StatusCode::NOT_FOUND, "user not found"));
    }
    let user = store.user(&id).ok().flatten();
    let name = user.as_ref().map_or("", |u| u.name.as_str()).to_owned();
    let mut what = Vec::new();
    if let Some(r) = role {
        what.push(format!("role {}", r.as_str()));
    }
    if input.password.is_some() {
        what.push("password reset".into());
    }
    if let Some(d) = input.disabled {
        what.push(if d { "disabled" } else { "enabled" }.into());
    }
    let _ = store.audit(&actor.name, "user.update", &name, &what.join(", "));
    Ok(Json(json!(user)))
}

async fn delete_user(
    State(app): State<Arc<App>>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult {
    let store = store(&app);
    let name = store
        .user(&id)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map(|u| u.name)
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "user not found"))?;
    store
        .delete_user(&id)
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let _ = store.audit(&actor.name, "user.delete", &name, "");
    Ok(Json(json!({ "deleted": id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_table() {
        let g = Method::GET;
        let p = Method::POST;
        let put = Method::PUT;
        let d = Method::DELETE;
        assert_eq!(required(&g, "/"), Need::Public);
        assert_eq!(required(&g, "/app.js"), Need::Public);
        assert_eq!(required(&p, "/api/session"), Need::Public);
        assert_eq!(required(&d, "/api/session"), Need::Viewer);
        assert_eq!(required(&g, "/api/jobs"), Need::Viewer);
        assert_eq!(required(&p, "/api/jobs"), Need::Developer);
        assert_eq!(required(&put, "/api/jobs/x"), Need::Developer);
        assert_eq!(required(&p, "/api/jobs/x/runs"), Need::Developer);
        assert_eq!(required(&p, "/api/jobs/x/approve"), Need::Approver);
        assert_eq!(required(&p, "/api/jobs/x/preview"), Need::Reviewer);
        assert!(Role::Approver.allows(Need::Reviewer) && !Role::Viewer.allows(Need::Reviewer));
        assert_eq!(required(&p, "/api/connections"), Need::Admin);
        assert_eq!(required(&p, "/api/connections/test"), Need::Admin);
        assert_eq!(required(&p, "/api/connections/x/test"), Need::Developer);
        assert_eq!(required(&d, "/api/connections/x"), Need::Admin);
        assert_eq!(required(&g, "/api/users"), Need::Admin);
        assert_eq!(required(&put, "/api/settings"), Need::Admin);
        assert_eq!(required(&g, "/api/settings"), Need::Viewer);
        assert_eq!(required(&p, "/api/something/new"), Need::Admin);
        assert!(Role::Developer.allows(Need::Developer) && !Role::Developer.allows(Need::Approver));
        assert!(Role::Approver.allows(Need::Approver) && !Role::Approver.allows(Need::Developer));
        assert!(Role::Admin.allows(Need::Approver) && !Role::Viewer.allows(Need::Developer));
    }

    #[test]
    fn verifies_legacy_argon2id() {
        // Generated with hash_password in 0.8.0 (argon2 0.5).
        let stored = "$argon2id$v=19$m=19456,t=2,p=1$0CfzY7v+NfZbiXtSbiqhCQ$haI5wPkD1H0PNkTZlPmQQdWY4q0yIbWGx0GiViNDVpc";
        assert!(verify_password("fixture-only-password", stored));
        assert!(!verify_password("wrong-password", stored));
    }

    #[test]
    fn passwords() {
        assert!(hash_password("short").is_err());
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("correct horse batterz", &hash));
        assert!(!verify_password("x", "not a hash"));
        assert_ne!(hash, hash_password("correct horse battery").unwrap());
    }

    #[test]
    fn setup_codes_and_names() {
        let code = setup_code().unwrap();
        assert_eq!(code.len(), 14);
        assert!(
            code.chars()
                .all(|c| c == '-' || c.is_ascii_uppercase() || c.is_ascii_digit())
        );
        assert!(valid_user_name("ayse.k").is_ok());
        assert!(valid_user_name("api").is_err());
        assert!(valid_user_name("a b").is_err());
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; cloak_session=abc; b=2"),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "c"), None);
    }

    #[test]
    fn last_admin_is_protected() {
        let dir = std::env::temp_dir().join(format!("cloak-auth-{}", new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("cloak.db")).unwrap();
        let admin = store
            .insert_user("root", Role::Admin, "long enough password")
            .unwrap();
        assert!(
            store
                .update_user(&admin, Some(Role::Viewer), None, None)
                .is_err()
        );
        assert!(store.update_user(&admin, None, None, Some(true)).is_err());
        assert!(store.delete_user(&admin).is_err());
        let second = store
            .insert_user("deputy", Role::Admin, "long enough password")
            .unwrap();
        assert!(
            store
                .update_user(&admin, Some(Role::Viewer), None, None)
                .unwrap()
        );
        assert!(store.delete_user(&second).is_err());
        let session = store.create_session(&admin).unwrap();
        assert_eq!(
            store.session_actor(&session).unwrap().unwrap().1.role,
            Role::Viewer
        );
        store
            .update_user(&admin, None, Some("another long password"), None)
            .unwrap();
        assert!(
            store.session_actor(&session).unwrap().is_none(),
            "password change ends sessions"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

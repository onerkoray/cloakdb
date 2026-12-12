//! `cloak serve`: the CloakDB web application.
//!
//! One process, one data directory (`cloak.db` + `master.key`), one port.
//! The UI is compiled into the binary; nothing is fetched at run time.

mod api;
mod approval;
mod auth;
mod engine;
mod generate;
mod mssql;
mod mysql;
mod pg;
mod preview;
mod report;
pub mod runner;
mod schedule;
mod secrets;
mod store;
mod tls;
mod transformers;
mod wording;

pub use schedule::parse_offset;

use axum::Router;

use axum::http::{HeaderValue, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use cloak_crypto::audit::AuditSigner;
use runner::RunHandle;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub struct ServeConfig {
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    /// Service credential for scripts: `Authorization: Bearer <token>` acts
    /// as the `api` user with the admin role.
    pub token: Option<String>,
    /// Mark the session cookie `Secure` (when served behind HTTPS).
    pub secure_cookies: bool,
    /// Extra host names accepted in the `Host` header (e.g. a reverse proxy name).
    pub allowed_hosts: Vec<String>,
    /// Minutes east of UTC at which job schedules are read (Türkiye: 180).
    pub utc_offset: i32,
}

pub struct App {
    store: Arc<Mutex<store::Store>>,
    vault: secrets::Vault,
    signer: Arc<AuditSigner>,
    runs: Mutex<HashMap<String, Arc<RunHandle>>>,
    token: Option<String>,
    allowed_hosts: Vec<String>,
    utc_offset: i32,
    secure_cookies: bool,
    /// One-time code for creating the first user; `None` once users exist.
    setup_code: Mutex<Option<String>>,
    throttle: auth::Throttle,
}

const INDEX: &str = include_str!("../../../web/index.html");
const APP_JS: &str = include_str!("../../../web/app.js");
const APP_CSS: &str = include_str!("../../../web/app.css");
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(body: impl IntoResponse, content_type: &'static str) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// Starts scheduled jobs. Wakes a few seconds into every minute and starts
/// each job whose schedule matched a minute since the last wake. A job that
/// is still running is skipped for that minute, and the skip is audited.
async fn scheduler(app: Arc<App>) {
    let mut last = schedule::unix_minute_now();
    loop {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        tokio::time::sleep(std::time::Duration::from_secs(62 - secs % 60)).await;
        let now = schedule::unix_minute_now();
        if now <= last {
            continue;
        }
        let jobs = match app.store.lock() {
            Ok(store) => store.jobs().unwrap_or_default(),
            Err(_) => continue,
        };
        for job in jobs {
            let Some(cron) = api::job_schedule(&job) else {
                continue;
            };
            if !cron.due(last, now, app.utc_offset) {
                continue;
            }
            if let Err(error) = api::launch(&app, &job.id, "scheduler")
                && let Ok(store) = app.store.lock()
            {
                let _ = store.audit("scheduler", "run.skipped", &job.name, error.text());
            }
        }
        last = now;
    }
}

pub async fn serve(config: ServeConfig) -> Result<(), String> {
    std::fs::create_dir_all(&config.data_dir)
        .map_err(|e| format!("cannot create {}: {e}", config.data_dir.display()))?;
    let vault = secrets::Vault::open_or_create(&config.data_dir.join("master.key"))?;
    let store = store::Store::open(&config.data_dir.join("cloak.db"))?;
    let signer = match store.setting("signing_key")? {
        Some(sealed) => {
            let seed = vault.open(&sealed)?;
            AuditSigner::from_hex(std::str::from_utf8(&seed).map_err(|_| "corrupt signing key")?)
                .map_err(|e| e.to_string())?
        }
        None => {
            let signer = AuditSigner::generate().map_err(|e| e.to_string())?;
            store.set_setting("signing_key", &vault.seal(signer.secret_hex().as_bytes()))?;
            store.audit("local", "server.init", "signing key", &signer.public_hex())?;
            signer
        }
    };
    let public = signer.public_hex();
    let plugins = cloak_core::plugin::load_dir(&config.data_dir.join("plugins"))?;
    let setup_code = if store.user_count()? == 0 {
        Some(auth::setup_code()?)
    } else {
        None
    };
    let app = Arc::new(App {
        store: Arc::new(Mutex::new(store)),
        vault,
        signer: Arc::new(signer),
        runs: Mutex::new(HashMap::new()),
        token: config.token,
        allowed_hosts: config.allowed_hosts,
        utc_offset: config.utc_offset,
        secure_cookies: config.secure_cookies,
        setup_code: Mutex::new(setup_code.clone()),
        throttle: auth::Throttle::default(),
    });
    tokio::spawn(scheduler(app.clone()));
    let router = Router::new()
        .route(
            "/",
            get(|| async { asset(INDEX, "text/html; charset=utf-8") }),
        )
        .route(
            "/app.js",
            get(|| async { asset(APP_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/app.css",
            get(|| async { asset(APP_CSS, "text/css; charset=utf-8") }),
        )
        .route(
            "/i18n.js",
            get(|| async {
                asset(
                    include_bytes!("../../../web/i18n.js").as_slice(),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/studio-i18n.js",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/i18n.js").as_slice(),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/theme.js",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/theme.js").as_slice(),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/kit.css",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/kit.css").as_slice(),
                    "text/css; charset=utf-8",
                )
            }),
        )
        .route(
            "/favicon.svg",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/favicon.svg").as_slice(),
                    "image/svg+xml",
                )
            }),
        )
        .route(
            "/fonts/inter-latin-ext-wght-normal.woff2",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/fonts/inter-latin-ext-wght-normal.woff2")
                        .as_slice(),
                    "font/woff2",
                )
            }),
        )
        .route(
            "/fonts/inter-latin-wght-normal.woff2",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/fonts/inter-latin-wght-normal.woff2").as_slice(),
                    "font/woff2",
                )
            }),
        )
        .route(
            "/fonts/jetbrains-mono-latin-ext-wght-normal.woff2",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/fonts/jetbrains-mono-latin-ext-wght-normal.woff2")
                        .as_slice(),
                    "font/woff2",
                )
            }),
        )
        .route(
            "/fonts/jetbrains-mono-latin-wght-normal.woff2",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/fonts/jetbrains-mono-latin-wght-normal.woff2")
                        .as_slice(),
                    "font/woff2",
                )
            }),
        )
        .route(
            "/fonts/OFL-Inter.txt",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/fonts/OFL-Inter.txt").as_slice(),
                    "text/plain; charset=utf-8",
                )
            }),
        )
        .route(
            "/fonts/OFL-JetBrainsMono.txt",
            get(|| async {
                asset(
                    include_bytes!("../../../ui/fonts/OFL-JetBrainsMono.txt").as_slice(),
                    "text/plain; charset=utf-8",
                )
            }),
        )
        .merge(api::routes())
        .merge(auth::routes())
        .merge(approval::routes())
        .layer(middleware::from_fn_with_state(app.clone(), auth::guard))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;
    eprintln!(
        "cloak: serving http://{} (data: {})",
        config.listen,
        config.data_dir.display()
    );
    eprintln!("cloak: attestations are signed with {public}");
    for (name, sha) in &plugins {
        eprintln!("cloak: plugin {name} ({sha})");
    }
    if let Some(code) = &setup_code {
        eprintln!(
            "cloak: no users yet. Open the app and create the first admin with setup code {code}"
        );
        eprintln!("       (or run `cloak user add --role admin` while the server is stopped)");
    }
    eprintln!(
        "cloak: schedules run at UTC{}",
        schedule::format_offset(config.utc_offset)
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
}

/// Adds a user to the data directory's metadata store (for `cloak user add`).
pub fn add_user(
    data_dir: &std::path::Path,
    name: &str,
    role: &str,
    password: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let store = store::Store::open(&data_dir.join("cloak.db"))?;
    let role = auth::Role::parse(role)?;
    store.insert_user(name, role, password)?;
    store.audit("cli", "user.create", name, role.as_str())
}

/// Sets a user's password (for `cloak user passwd`).
pub fn set_password(data_dir: &std::path::Path, name: &str, password: &str) -> Result<(), String> {
    let store = store::Store::open(&data_dir.join("cloak.db"))?;
    let user = store
        .users()?
        .into_iter()
        .find(|u| u.name == name)
        .ok_or_else(|| format!("no user named {name}"))?;
    store.update_user(&user.id, None, Some(password), Some(false))?;
    store.audit("cli", "user.password", name, "reset")
}

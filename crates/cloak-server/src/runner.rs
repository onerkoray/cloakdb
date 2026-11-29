//! Executes a job: source snapshot → transformer → destination transaction.
//!
//! * The source is read inside one `REPEATABLE READ READ ONLY` transaction,
//!   so every table comes from the same snapshot and filters cannot write.
//! * The destination load runs in one transaction; it commits only after
//!   every table succeeded (and the risk gate, if set, passed).
//! * Tables load parent-first along foreign keys.
//! * Rows stream through `COPY ... TO STDOUT` and `COPY ... FROM STDIN`;
//!   memory holds one chunk at a time, nothing touches the disk.

use crate::engine::{Conn, Kind};
use crate::generate;
use crate::mssql;
use crate::mysql;
use crate::pg;
use crate::store::{JobRow, Store, now};
use crate::wording;
use bytes::BytesMut;
use cloak_core::{RiskAnalyzer, Severity, TableTransformer};
use cloak_crypto::RootKey;
use cloak_crypto::audit::{self, AuditSigner};
use cloak_policy::{Catalog, Policy};
use futures_util::{SinkExt, StreamExt, pin_mut};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

const MAX_LINE: usize = 1024 * 1024;
const FLUSH_AT: usize = 256 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JobOptions {
    /// Per-table SQL `WHERE` conditions on the source, e.g. `order_date >= '2026-01-01'`.
    pub filters: std::collections::BTreeMap<String, String>,
    /// Empty the destination tables (in the same transaction) before loading.
    pub truncate: bool,
    /// Carry parent filters to child tables along foreign keys (default on),
    /// so a subset keeps referential integrity.
    pub follow_foreign_keys: Option<bool>,
    /// Withhold COMMIT when risk reaches `high` or `medium`.
    pub risk_gate: Option<String>,
    /// Five-field cron expression; see `schedule.rs`. Empty or absent: manual only.
    pub schedule: Option<String>,
    /// Generate synthetic rows from the destination schema instead of
    /// copying a source (source and destination are the same connection).
    pub generate: Option<GenerateOptions>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GenerateOptions {
    /// Rows per table; tables not listed get `default_rows`.
    pub rows: std::collections::BTreeMap<String, u64>,
    /// Default 1000.
    pub default_rows: Option<u64>,
}

pub struct RunHandle {
    pub cancel: AtomicBool,
    pub rows: AtomicI64,
}

pub struct RunContext {
    pub store: Arc<Mutex<Store>>,
    pub signer: Arc<AuditSigner>,
    pub handle: Arc<RunHandle>,
    pub run_id: String,
}

impl RunContext {
    fn event(&self, level: &str, message: impl AsRef<str>) {
        if let Ok(store) = self.store.lock() {
            let _ = store.event(&self.run_id, level, message.as_ref());
        }
    }

    fn cancelled(&self) -> Result<(), String> {
        if self.handle.cancel.load(Ordering::Relaxed) {
            Err("kullanıcı tarafından iptal edildi".into())
        } else {
            Ok(())
        }
    }
}

pub struct Endpoints {
    pub source_name: String,
    pub source: crate::tls::Endpoint,
    pub source_hint: String,
    pub destination_name: String,
    pub destination: crate::tls::Endpoint,
    pub destination_hint: String,
}

/// Runs the job and returns the signed result document.
pub async fn execute(job: &JobRow, ends: &Endpoints, ctx: &RunContext) -> Result<Value, String> {
    let started = now();
    let policy = Policy::parse(job.policy.as_bytes()).map_err(|e| e.to_string())?;
    let options: JobOptions =
        serde_json::from_value(job.options.clone()).map_err(|e| format!("job options: {e}"))?;
    let gate = match options.risk_gate.as_deref() {
        None | Some("") => None,
        Some("high") => Some(Severity::High),
        Some("medium") => Some(Severity::Medium),
        Some(other) => return Err(format!("unknown risk gate '{other}'")),
    };

    if let Some(generate) = &options.generate {
        return execute_generate(job, ends, ctx, &policy, &options, generate, started).await;
    }
    let mut source = Conn::connect(&ends.source)
        .await
        .map_err(|e| format!("source: {e}"))?;
    let mut destination = Conn::connect(&ends.destination)
        .await
        .map_err(|e| format!("destination: {e}"))?;
    if source.kind() != destination.kind() {
        return Err("source and destination must be the same kind of database".into());
    }
    let kind = source.kind();
    ctx.event(
        "info",
        format!("bağlandı: {} → {}", ends.source_hint, ends.destination_hint),
    );

    source
        .begin_snapshot()
        .await
        .map_err(|e| format!("source snapshot: {e}"))?;
    let catalog_text = source
        .catalog_json(&job.schema_name)
        .await
        .map_err(|e| format!("source catalog: {e}"))?;
    let catalog =
        Catalog::parse(catalog_text.as_bytes()).map_err(|e| format!("source catalog: {e}"))?;
    let previous = ctx
        .store
        .lock()
        .ok()
        .and_then(|s| s.source_snapshot(&job.id).ok().flatten());
    let changes = match previous.as_deref().map(|t| Catalog::parse(t.as_bytes())) {
        Some(Ok(old)) => old.diff(&catalog),
        _ => Vec::new(),
    };
    if previous.is_none() {
        ctx.event(
            "info",
            "ilk çalıştırma: kaynak şema bu çalıştırma başarılı olursa kaydedilecek",
        );
    } else if changes.is_empty() {
        ctx.event(
            "info",
            "kaynak şema son başarılı çalıştırmadan beri değişmedi",
        );
    }
    for change in &changes {
        ctx.event(
            if change.kind.needs_review() {
                "warn"
            } else {
                "info"
            },
            format!("şema değişikliği: {}", wording::change(change)),
        );
    }
    let plan = catalog.plan(&policy);
    if !plan.is_ready() {
        report_issues(ctx, &plan);
        let issues: Vec<&str> = plan.issue_codes().collect();
        return Err(format!(
            "the policy does not match the source schema ({} issues: {}); open the job's plan for details",
            issues.len(),
            issues.join(", ")
        ));
    }
    let order = pg::load_order(&policy, &catalog)?;
    ctx.event(
        "info",
        format!("plan hazır, yükleme sırası: {}", order.join(" → ")),
    );
    let filters = if options.follow_foreign_keys.unwrap_or(true) {
        pg::propagate_filters(kind, &order, &catalog, &options.filters)
    } else {
        options.filters.clone()
    };
    for table in filters.keys().filter(|t| !options.filters.contains_key(*t)) {
        ctx.event("info", format!("{table}: alt küme üst tablolarını izliyor"));
    }

    let destination_text = destination
        .catalog_json(&job.schema_name)
        .await
        .map_err(|e| format!("destination catalog: {e}"))?;
    let destination_catalog = Catalog::parse(destination_text.as_bytes())
        .map_err(|e| format!("destination catalog: {e}"))?;
    let fit = catalog.check_destination(&destination_catalog, &policy);
    if !fit.is_ready() {
        report_issues(ctx, &fit);
        return Err(format!(
            "hedef şema bu politikanın yazdığı kolonları alamıyor ({} sorun); hiçbir şey yazılmadı",
            fit.issues().count()
        ));
    }
    ctx.event("info", "hedef şema uyumlu");

    destination
        .begin()
        .await
        .map_err(|e| format!("destination: {e}"))?;
    if options.truncate {
        destination
            .empty_tables(&order)
            .await
            .map_err(|e| format!("truncate: {e}"))?;
        ctx.event("info", format!("{} hedef tablo boşaltıldı", order.len()));
    }

    let root = RootKey::ephemeral().map_err(|e| e.to_string())?;
    let mut risk = RiskAnalyzer::new(&root, &policy);
    let mut output = blake3::Hasher::new();
    let mut tables = Vec::new();
    let mut columns = Vec::new();
    let mut total: i64 = 0;

    for table in &order {
        ctx.cancelled()?;
        let names: Vec<&str> = policy.tables()[table].keys().map(String::as_str).collect();
        let mut transformer = TableTransformer::new(&policy, &root, table, &names)
            .map_err(|e| format!("{table}: {e}"))?;
        let select = names
            .iter()
            .map(|n| match kind {
                Kind::SqlServer => mssql::select_item(n, catalog.data_type(table, n)),
                _ => kind.quote_ident(n),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let filter = filters
            .get(table)
            .map(|f| f.trim())
            .filter(|f| !f.is_empty());
        let query = format!(
            "SELECT {select} FROM {}{}",
            kind.quote_table(table),
            filter.map(|f| format!(" WHERE {f}")).unwrap_or_default()
        );
        risk.begin_table(table, &transformer);
        let mut pump = Pump {
            table,
            transformer: &mut transformer,
            risk: &mut risk,
            output: &mut output,
            rows: 0,
        };
        let progress = |rows: i64| -> Result<(), String> {
            ctx.handle.rows.store(total + rows, Ordering::Relaxed);
            ctx.cancelled()
        };
        let written = match (&mut source, &mut destination) {
            (Conn::Pg(src), Conn::Pg(dst)) => {
                copy_pg(src, dst, &query, &mut pump, &progress).await?
            }
            (Conn::My(src), Conn::My(dst)) => {
                copy_mysql(src, dst, &query, &mut pump, &progress).await?
            }
            (Conn::Ms(src), Conn::Ms(dst)) => {
                copy_mssql(src, dst, &query, &mut pump, &progress).await?
            }
            _ => return Err("source and destination must be the same kind of database".into()),
        };
        let rows = pump.rows;
        if written != rows {
            return Err(format!(
                "{table}: read {rows} rows but the destination accepted {written}"
            ));
        }
        total += rows;
        ctx.handle.rows.store(total, Ordering::Relaxed);
        ctx.event(
            "info",
            format!(
                "{table}: {rows} satır{}",
                if filter.is_some() { " (alt küme)" } else { "" }
            ),
        );
        tables.push(json!({ "table": table, "rows": rows, "filter": filter }));
        columns.extend(transformer.into_stats().into_iter().map(|c| {
            json!({ "table": c.table, "column": c.column, "rule": c.rule,
                    "transformed": c.transformed, "nulls": c.nulls, "invalid": c.invalid })
        }));
    }

    let report = risk.report();
    for finding in &report.findings {
        ctx.event(
            if finding.severity == "high" {
                "warn"
            } else {
                "info"
            },
            format!(
                "risk [{}] {}",
                finding.severity,
                wording::risk(&serde_json::to_value(finding).unwrap_or_default())
            ),
        );
    }
    if let Some(level) = gate
        && report.reaches(level)
    {
        let _ = destination.execute("ROLLBACK").await;
        return Err(format!(
            "risk '{}' düzeyine ulaştı: hedef geri alındı, hiçbir şey yazılmadı",
            level.as_str()
        ));
    }
    ctx.cancelled()?;
    destination
        .execute("COMMIT")
        .await
        .map_err(|e| format!("commit: {e}"))?;
    let _ = source.execute("COMMIT").await;
    if let Ok(store) = ctx.store.lock() {
        let _ = store.set_source_snapshot(&job.id, &catalog_text);
    }
    ctx.event(
        "info",
        format!("{} tabloda {total} satır yazıldı (COMMIT)", tables.len()),
    );

    let payload = json!({
        "tool": { "name": "cloakdb", "version": env!("CARGO_PKG_VERSION") },
        "status": "committed",
        "job": { "id": job.id, "name": job.name, "schema": job.schema_name },
        "run": { "id": ctx.run_id, "started_at": started, "finished_at": now(), "key_mode": root.mode().as_str() },
        "source": { "name": ends.source_name, "endpoint": ends.source_hint },
        "destination": { "name": ends.destination_name, "endpoint": ends.destination_hint },
        "policy": { "sha256": audit::sha256_hex(job.policy.as_bytes()) },
        "catalog": { "sha256": audit::sha256_hex(catalog_text.as_bytes()) },
        "schema_changes": changes,
        "output": { "blake3": output.finalize().to_hex().to_string() },
        "totals": { "tables": tables.len(), "rows": total },
        "tables": tables,
        "columns": columns,
        "risk": serde_json::to_value(&report).map_err(|e| e.to_string())?,
    });
    let attestation = audit::attest(payload, Some(&ctx.signer));
    serde_json::to_value(&attestation).map_err(|e| e.to_string())
}

/// A generate job: destination catalog → synthetic rows → one transaction.
async fn execute_generate(
    job: &JobRow,
    ends: &Endpoints,
    ctx: &RunContext,
    policy: &Policy,
    options: &JobOptions,
    generate: &GenerateOptions,
    started: String,
) -> Result<Value, String> {
    let mut destination = Conn::connect(&ends.destination)
        .await
        .map_err(|e| format!("destination: {e}"))?;
    ctx.event(
        "info",
        format!("bağlandı: {} (üretim)", ends.destination_hint),
    );
    let catalog_text = destination
        .catalog_json(&job.schema_name)
        .await
        .map_err(|e| format!("destination catalog: {e}"))?;
    let catalog =
        Catalog::parse(catalog_text.as_bytes()).map_err(|e| format!("destination catalog: {e}"))?;
    let plan = catalog.plan(policy);
    if !plan.is_ready() {
        report_issues(ctx, &plan);
        return Err(format!(
            "the policy does not match the schema ({} issues); open the job's plan for details",
            plan.issues().count()
        ));
    }
    let order = pg::load_order(policy, &catalog)?;
    let root = RootKey::ephemeral().map_err(|e| e.to_string())?;
    let plans = generate::plan(
        policy,
        &catalog,
        &order,
        &generate.rows,
        generate.default_rows.unwrap_or(1000),
        &root,
    )?;
    let referenced: std::collections::HashSet<(String, String)> = catalog
        .foreign_key_columns()
        .map(|(_, _, pt, pc)| (pt.to_owned(), pc.to_owned()))
        .collect();
    ctx.event(
        "info",
        format!("üretim planı hazır, yükleme sırası: {}", order.join(" → ")),
    );
    destination
        .begin()
        .await
        .map_err(|e| format!("destination: {e}"))?;
    if options.truncate {
        destination
            .empty_tables(&order)
            .await
            .map_err(|e| format!("truncate: {e}"))?;
        ctx.event("info", format!("{} hedef tablo boşaltıldı", order.len()));
    }
    let mut rng = generate::Rng::seeded()?;
    let mut keys = generate::Keys::default();
    let mut output = blake3::Hasher::new();
    let mut tables = Vec::new();
    let mut total: i64 = 0;
    for p in &plans {
        ctx.cancelled()?;
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let made = generate::rows(p, &mut rng, &mut keys, &referenced, |line| {
            output.update(line);
            lines.push(line.to_vec());
            Ok(())
        })?;
        let written = write_lines(&mut destination, &p.table, &p.columns(), &lines).await?;
        if written != made as i64 {
            return Err(format!(
                "{}: generated {made} rows but the destination accepted {written}",
                p.table
            ));
        }
        total += written;
        ctx.handle.rows.store(total, Ordering::Relaxed);
        let short = if made < p.rows {
            format!(
                " ({} istendi; bileşik anahtar için farklı kombinasyon kalmadı)",
                p.rows
            )
        } else {
            String::new()
        };
        ctx.event("info", format!("{}: {made} satır üretildi{short}", p.table));
        tables.push(json!({ "table": p.table, "rows": made, "requested": p.rows }));
    }
    ctx.cancelled()?;
    destination
        .execute("COMMIT")
        .await
        .map_err(|e| format!("commit: {e}"))?;
    ctx.event(
        "info",
        format!("{} tabloda {total} satır yazıldı (COMMIT)", tables.len()),
    );
    let payload = json!({
        "tool": { "name": "cloakdb", "version": env!("CARGO_PKG_VERSION") },
        "status": "committed",
        "mode": "generate",
        "job": { "id": job.id, "name": job.name, "schema": job.schema_name },
        "run": { "id": ctx.run_id, "started_at": started, "finished_at": now(), "key_mode": root.mode().as_str() },
        "source": { "name": "üretim (kaynak okunmadı)", "endpoint": "" },
        "destination": { "name": ends.destination_name, "endpoint": ends.destination_hint },
        "policy": { "sha256": audit::sha256_hex(job.policy.as_bytes()) },
        "catalog": { "sha256": audit::sha256_hex(catalog_text.as_bytes()) },
        "output": { "blake3": output.finalize().to_hex().to_string() },
        "totals": { "tables": tables.len(), "rows": total },
        "tables": tables,
        "columns": [],
        "risk": { "k": 0, "findings": [] },
    });
    let attestation = audit::attest(payload, Some(&ctx.signer));
    serde_json::to_value(&attestation).map_err(|e| e.to_string())
}

/// Writes COPY text lines (each ending in a newline) into `table` inside
/// the open destination transaction; returns the rows written.
async fn write_lines(
    destination: &mut Conn,
    table: &str,
    columns: &[&str],
    lines: &[Vec<u8>],
) -> Result<i64, String> {
    match destination {
        Conn::Pg(client) => {
            let kind = Kind::Postgres;
            let sql = format!(
                "COPY {} ({}) FROM STDIN",
                kind.quote_table(table),
                columns
                    .iter()
                    .map(|c| kind.quote_ident(c))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let writer = client
                .copy_in(&sql)
                .await
                .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))?;
            pin_mut!(writer);
            let mut out = BytesMut::with_capacity(FLUSH_AT + MAX_LINE);
            for line in lines {
                out.extend_from_slice(line);
                if out.len() >= FLUSH_AT {
                    writer
                        .send(out.split().freeze())
                        .await
                        .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))?;
                }
            }
            if !out.is_empty() {
                writer
                    .send(out.split().freeze())
                    .await
                    .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))?;
            }
            let n = writer
                .as_mut()
                .finish()
                .await
                .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))?;
            Ok(n as i64)
        }
        Conn::My(conn) => {
            let mut inserter = mysql::Inserter::new(table, columns);
            for line in lines {
                inserter.push(conn, line).await?;
            }
            inserter.flush(conn).await?;
            Ok(inserter.written as i64)
        }
        Conn::Ms(conn) => {
            let mut inserter = mssql::Inserter::new(table, columns);
            for line in lines {
                inserter.push(conn, line).await?;
            }
            inserter.flush(conn).await?;
            Ok(inserter.written as i64)
        }
    }
}

/// Per-table row processing shared by every engine: transform, digest,
/// risk accounting, count.
struct Pump<'a> {
    table: &'a str,
    transformer: &'a mut TableTransformer,
    risk: &'a mut RiskAnalyzer,
    output: &'a mut blake3::Hasher,
    rows: i64,
}

impl Pump<'_> {
    /// Transforms one COPY text row (without newline); the result ends
    /// with a newline.
    fn row(&mut self, line: &[u8]) -> Result<&[u8], String> {
        let table = self.table;
        let n = self.rows + 1;
        let line =
            std::str::from_utf8(line).map_err(|_| format!("{table}: row {n} is not UTF-8"))?;
        let bytes = self
            .transformer
            .transform(line)
            .map_err(|e| format!("{table}: row {n}: {e}"))?;
        self.output.update(bytes);
        self.risk.row(&self.transformer.fields());
        self.rows += 1;
        // Re-borrow after the risk update; the transformer still holds the row.
        Ok(self.transformer.last_row())
    }
}

/// Batches in flight between the reading and the writing side of a copy.
const IN_FLIGHT: usize = 4;

/// PostgreSQL to PostgreSQL: COPY out, COPY in, 256 KiB chunks. Reading and
/// transforming run concurrently with writing; both connections stay in
/// their single transactions.
async fn copy_pg(
    source: &tokio_postgres::Client,
    destination: &tokio_postgres::Client,
    query: &str,
    pump: &mut Pump<'_>,
    progress: &(dyn Fn(i64) -> Result<(), String> + Sync),
) -> Result<i64, String> {
    let table = pump.table;
    let copy_in = pump
        .transformer
        .copy_header()
        .trim_end_matches(';')
        .to_owned();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(IN_FLIGHT);
    let read = async move {
        let reader = source
            .copy_out(&format!("COPY ({query}) TO STDOUT"))
            .await
            .map_err(|e| format!("{table}: read: {}", pg::describe(&e)))?;
        pin_mut!(reader);
        let mut pending: Vec<u8> = Vec::new();
        let mut out = BytesMut::with_capacity(FLUSH_AT + MAX_LINE);
        while let Some(chunk) = reader.next().await {
            let chunk = chunk.map_err(|e| format!("{table}: read: {}", pg::describe(&e)))?;
            pending.extend_from_slice(&chunk);
            let mut start = 0;
            while let Some(offset) = pending[start..].iter().position(|b| *b == b'\n') {
                let end = start + offset;
                out.extend_from_slice(pump.row(&pending[start..end])?);
                start = end + 1;
            }
            pending.drain(..start);
            if pending.len() > MAX_LINE {
                return Err(format!("{table}: a row exceeds 1 MiB"));
            }
            if out.len() >= FLUSH_AT {
                progress(pump.rows)?;
                if tx.send(out.split().freeze()).await.is_err() {
                    return Ok(());
                }
            }
        }
        if !pending.is_empty() {
            return Err(format!("{table}: the source stream ended mid-row"));
        }
        if !out.is_empty() {
            let _ = tx.send(out.split().freeze()).await;
        }
        Ok::<(), String>(())
    };
    let write = async {
        let writer = destination
            .copy_in(&copy_in)
            .await
            .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))?;
        pin_mut!(writer);
        while let Some(chunk) = rx.recv().await {
            writer
                .send(chunk)
                .await
                .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))?;
        }
        writer
            .as_mut()
            .finish()
            .await
            .map_err(|e| format!("{table}: write: {}", pg::describe(&e)))
    };
    let (read, written) = tokio::join!(read, write);
    read?;
    Ok(written? as i64)
}

/// MySQL to MySQL: text-protocol rows in, multi-row INSERTs out, reading
/// and writing concurrently.
async fn copy_mysql(
    source: &mut mysql_async::Conn,
    destination: &mut mysql_async::Conn,
    query: &str,
    pump: &mut Pump<'_>,
    progress: &(dyn Fn(i64) -> Result<(), String> + Sync),
) -> Result<i64, String> {
    use mysql_async::prelude::Queryable;
    let table = pump.table;
    let columns: Vec<String> = pump
        .transformer
        .output_columns()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Vec<u8>>>(IN_FLIGHT);
    let read = async move {
        let mut result = source
            .query_iter(query)
            .await
            .map_err(|e| format!("{table}: read: {}", mysql::describe(e)))?;
        let mut line = Vec::with_capacity(4096);
        let mut batch = Vec::with_capacity(BATCH);
        while let Some(row) = result
            .next()
            .await
            .map_err(|e| format!("{table}: read: {}", mysql::describe(e)))?
        {
            line.clear();
            for (i, value) in row.unwrap().iter().enumerate() {
                if i > 0 {
                    line.push(b'\t');
                }
                mysql::push_field(&mut line, value)
                    .map_err(|e| format!("{table}: row {}: {e}", pump.rows + 1))?;
            }
            batch.push(pump.row(&line)?.to_vec());
            if batch.len() >= BATCH {
                progress(pump.rows)?;
                if tx.send(std::mem::take(&mut batch)).await.is_err() {
                    return Ok(());
                }
            }
        }
        if !batch.is_empty() {
            let _ = tx.send(batch).await;
        }
        Ok::<(), String>(())
    };
    let write = async {
        let names: Vec<&str> = columns.iter().map(String::as_str).collect();
        let mut inserter = mysql::Inserter::new(table, &names);
        while let Some(batch) = rx.recv().await {
            for line in &batch {
                inserter.push(destination, line).await?;
            }
        }
        inserter.flush(destination).await?;
        Ok::<i64, String>(inserter.written as i64)
    };
    let (read, written) = tokio::join!(read, write);
    read?;
    written
}

/// SQL Server to SQL Server: rows read as text, OPENJSON batches out,
/// reading and writing concurrently.
async fn copy_mssql(
    source: &mut mssql::Conn,
    destination: &mut mssql::Conn,
    query: &str,
    pump: &mut Pump<'_>,
    progress: &(dyn Fn(i64) -> Result<(), String> + Sync),
) -> Result<i64, String> {
    let table = pump.table;
    let columns: Vec<String> = pump
        .transformer
        .output_columns()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Vec<u8>>>(IN_FLIGHT);
    let read = async move {
        let mut stream = mssql::rows(source, query)
            .await
            .map_err(|e| format!("{table}: read: {e}"))?;
        let mut batch = Vec::with_capacity(BATCH);
        while let Some(line) = stream
            .next_line()
            .await
            .map_err(|e| format!("{table}: read: {e}"))?
        {
            batch.push(pump.row(line)?.to_vec());
            if batch.len() >= BATCH {
                progress(pump.rows)?;
                if tx.send(std::mem::take(&mut batch)).await.is_err() {
                    return Ok(());
                }
            }
        }
        if !batch.is_empty() {
            let _ = tx.send(batch).await;
        }
        Ok::<(), String>(())
    };
    let write = async {
        let names: Vec<&str> = columns.iter().map(String::as_str).collect();
        let mut inserter = mssql::Inserter::new(table, &names);
        while let Some(batch) = rx.recv().await {
            for line in &batch {
                inserter.push(destination, line).await?;
            }
        }
        inserter.flush(destination).await?;
        Ok::<i64, String>(inserter.written as i64)
    };
    let (read, written) = tokio::join!(read, write);
    read?;
    written
}

/// Rows per batch handed from the reading to the writing side.
const BATCH: usize = 5000;

/// Logs up to 30 plan issues, one event each.
fn report_issues(ctx: &RunContext, report: &cloak_policy::Report) {
    let total = report.issues().count();
    for (table, column, code) in report.issues().take(30) {
        ctx.event("error", wording::issue(table, column, code));
    }
    if total > 30 {
        ctx.event("error", format!("… ve {} sorun daha", total - 30));
    }
}

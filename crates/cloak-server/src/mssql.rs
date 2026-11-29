//! SQL Server: connecting, the catalog, and rows as COPY text.
//!
//! Connection strings are `sqlserver://user:pass@host:1433/database`
//! (also `mssql://`), with SQL Server authentication. Unlike MySQL, SQL
//! Server has real schemas, so a job's schema is the schema read and
//! written (for example `dbo`), as with PostgreSQL.
//!
//! Every column is read as text (`CONVERT(nvarchar(max), …)`, with ISO
//! styles for dates and times), escaped into COPY text for the engine, and
//! the transformed values go back as `nvarchar` parameters of multi-row
//! `INSERT`s, which SQL Server converts to the column types.
//!
//! The source is read in one `SNAPSHOT` transaction, which needs
//! `ALTER DATABASE … SET ALLOW_SNAPSHOT_ISOLATION ON` on the source
//! database; without it the run stops rather than taking shared locks on
//! production tables.
//!
//! TLS: `sslmode=disable` (the default), `require` or `verify-full`, with
//! the system roots, `sslrootcert` (one PEM certificate) or a pasted CA.
//! Both TLS modes verify the chain and the host name.

use crate::tls::{Endpoint, SslMode};
use futures_util::StreamExt;
use serde_json::{Map, Value as Json, json};
use std::collections::BTreeMap;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, ToSql};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

pub type Conn = Client<Compat<TcpStream>>;

pub fn is_mssql(url: &str) -> bool {
    let url = url.trim_start();
    url.starts_with("sqlserver://") || url.starts_with("mssql://")
}

#[derive(Debug, PartialEq)]
struct Parsed {
    user: String,
    password: String,
    host: String,
    port: u16,
    database: String,
    mode: SslMode,
    root_file: Option<String>,
}

fn parse(url: &str) -> Result<Parsed, String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("sqlserver://")
        .or_else(|| url.strip_prefix("mssql://"))
        .ok_or("a SQL Server connection string starts with sqlserver://")?;
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (auth, location) = main
        .rsplit_once('@')
        .ok_or("the connection string needs user:password@host")?;
    let (user, password) = auth.split_once(':').unwrap_or((auth, ""));
    let (address, database) = location.split_once('/').ok_or(
        "the connection string must name a database: sqlserver://user:pass@host:1433/database",
    )?;
    let (host, port) = match address.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|_| format!("invalid port `{p}`"))?,
        ),
        None => (address, 1433),
    };
    if host.is_empty() || database.is_empty() || user.is_empty() {
        return Err("the connection string needs a user, a host and a database".into());
    }
    let mut mode = SslMode::Disable;
    let mut root_file = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "sslmode" => {
                mode = match value {
                    "disable" => SslMode::Disable,
                    "require" => SslMode::Require,
                    "verify-full" => SslMode::VerifyFull,
                    "prefer" | "allow" | "verify-ca" => {
                        return Err(format!(
                            "sslmode={value} is not available for SQL Server; use disable, require or verify-full"
                        ));
                    }
                    other => return Err(format!("unsupported sslmode `{other}`")),
                }
            }
            "sslrootcert" if value != "system" && !value.is_empty() => {
                root_file = Some(crate::tls::percent_decode(value)?);
            }
            "sslrootcert" => {}
            other => return Err(format!("unsupported option `{other}`")),
        }
    }
    let decode = crate::tls::percent_decode;
    Ok(Parsed {
        user: decode(user)?,
        password: decode(password)?,
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        port,
        database: decode(database)?,
        mode,
        root_file,
    })
}

pub fn url_hint(url: &str) -> Result<String, String> {
    let p = parse(url)?;
    Ok(format!(
        "{}:{}/{} as {}, tls {}",
        p.host,
        p.port,
        p.database,
        p.user,
        p.mode.as_str()
    ))
}

/// A pasted CA goes to a private temporary `.pem` file, because the driver
/// reads trust anchors from a path. Removed when dropped.
struct TempPem(std::path::PathBuf);

impl TempPem {
    fn write(pem: &str) -> Result<Self, String> {
        let mut raw = [0u8; 12];
        getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
        let path = std::env::temp_dir().join(format!("cloak-ca-{}.pem", hex::encode(raw)));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&path).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut file, pem.as_bytes()).map_err(|e| e.to_string())?;
        Ok(TempPem(path))
    }
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn describe(e: tiberius::error::Error) -> String {
    match &e {
        // 3952: snapshot isolation is not enabled on the database.
        tiberius::error::Error::Server(token) if token.code() == 3952 => format!(
            "{} ({}); enable it on the source with ALTER DATABASE <name> SET ALLOW_SNAPSHOT_ISOLATION ON",
            token.message(),
            token.code()
        ),
        tiberius::error::Error::Server(token) => format!("{} ({})", token.message(), token.code()),
        _ => e.to_string(),
    }
}

pub async fn connect(endpoint: &Endpoint) -> Result<Conn, String> {
    let p = parse(&endpoint.url)?;
    let mut config = Config::new();
    config.host(&p.host);
    config.port(p.port);
    config.database(&p.database);
    config.application_name("cloakdb");
    config.authentication(AuthMethod::sql_server(&p.user, &p.password));
    let mut _ca = None;
    if p.mode == SslMode::Disable {
        config.encryption(EncryptionLevel::NotSupported);
    } else {
        config.encryption(EncryptionLevel::Required);
        match (&endpoint.ca_pem, &p.root_file) {
            (Some(pem), _) => {
                crate::tls::check_pem(pem)?;
                let file = TempPem::write(pem)?;
                config.trust_cert_ca(file.0.to_string_lossy());
                _ca = Some(file);
            }
            (None, Some(path)) => config.trust_cert_ca(path),
            // System roots; certificates are never trusted blindly.
            (None, None) => {}
        }
    }
    let tcp = TcpStream::connect(config.get_addr())
        .await
        .map_err(|e| format!("cannot connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    Client::connect(config, tcp.compat_write())
        .await
        .map_err(|e| {
            let text = describe(e);
            match crate::tls::explain(&text) {
                Some(hint) => format!("cannot connect: {text} ({hint})"),
                None => format!("cannot connect: {text}"),
            }
        })
}

async fn first_text(
    conn: &mut Conn,
    sql: &str,
    params: &[&dyn ToSql],
) -> Result<Option<String>, String> {
    let row = conn
        .query(sql, params)
        .await
        .map_err(describe)?
        .into_row()
        .await
        .map_err(describe)?;
    Ok(row.and_then(|r| {
        r.try_get::<&str, usize>(0)
            .ok()
            .flatten()
            .map(str::to_owned)
    }))
}

pub async fn execute(conn: &mut Conn, sql: &str) -> Result<(), String> {
    conn.simple_query(sql)
        .await
        .map_err(describe)?
        .into_results()
        .await
        .map(|_| ())
        .map_err(describe)
}

pub async fn version(conn: &mut Conn) -> Result<String, String> {
    Ok(first_text(
        conn,
        "SELECT CONCAT(CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)), ' ', CAST(SERVERPROPERTY('Edition') AS nvarchar(128)))",
        &[],
    )
    .await?
    .unwrap_or_default())
}

pub async fn tls_version(conn: &mut Conn) -> Result<Option<String>, String> {
    let encrypted = first_text(
        conn,
        "SELECT CAST(CONNECTIONPROPERTY('encrypt_option') AS nvarchar(8))",
        &[],
    )
    .await?;
    Ok((encrypted.as_deref() == Some("TRUE")).then(|| "TLS".to_owned()))
}

pub async fn schemas(conn: &mut Conn) -> Result<Vec<String>, String> {
    let rows = conn
        .query(
            "SELECT name FROM sys.schemas
             WHERE name NOT IN ('sys', 'INFORMATION_SCHEMA', 'guest') AND name NOT LIKE 'db[_]%'
             ORDER BY name",
            &[],
        )
        .await
        .map_err(describe)?
        .into_first_result()
        .await
        .map_err(describe)?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            r.try_get::<&str, usize>(0)
                .ok()
                .flatten()
                .map(str::to_owned)
        })
        .collect())
}

/// `decimal(14,2)`, `nvarchar(120)`, `varchar(max)`, `datetime2(7)`, `int`.
fn type_name(ty: &str, max_length: i16, precision: u8, scale: u8) -> String {
    let len = |chars: i16| {
        if max_length == -1 {
            "max".to_owned()
        } else {
            chars.to_string()
        }
    };
    match ty {
        "char" | "varchar" | "binary" | "varbinary" => format!("{ty}({})", len(max_length)),
        "nchar" | "nvarchar" => format!("{ty}({})", len(max_length / 2)),
        "decimal" | "numeric" => format!("{ty}({precision},{scale})"),
        "datetime2" | "datetimeoffset" | "time" => format!("{ty}({scale})"),
        other => other.to_owned(),
    }
}

/// The catalog of one schema, in the format `postgres/catalog.sql` produces.
pub async fn catalog_json(conn: &mut Conn, schema: &str) -> Result<String, String> {
    let rows = conn
        .query(
            "SELECT t.name, c.name, c.is_nullable, ty.name, c.max_length, c.precision, c.scale,
                    c.is_computed, c.is_identity, CASE WHEN c.default_object_id <> 0 THEN 1 ELSE 0 END
             FROM sys.tables t
             JOIN sys.schemas s ON s.schema_id = t.schema_id
             JOIN sys.columns c ON c.object_id = t.object_id
             JOIN sys.types ty ON ty.user_type_id = c.user_type_id
             WHERE s.name = @P1
             ORDER BY t.name, c.column_id",
            &[&schema],
        )
        .await
        .map_err(describe)?
        .into_first_result()
        .await
        .map_err(describe)?;
    let mut tables: BTreeMap<String, Map<String, Json>> = BTreeMap::new();
    for r in &rows {
        let text = |i: usize| r.try_get::<&str, usize>(i).ok().flatten().unwrap_or("");
        let flag = |i: usize| r.try_get::<bool, usize>(i).ok().flatten().unwrap_or(false);
        let ty = text(3);
        let max_length = r.try_get::<i16, usize>(4).ok().flatten().unwrap_or(0);
        let precision = r.try_get::<u8, usize>(5).ok().flatten().unwrap_or(0);
        let scale = r.try_get::<u8, usize>(6).ok().flatten().unwrap_or(0);
        let has_default = r.try_get::<i32, usize>(9).ok().flatten().unwrap_or(0) != 0;
        let capacity = match ty {
            "char" | "varchar" if max_length == -1 => Some(i32::MAX as u32),
            "char" | "varchar" => Some(max_length.max(0) as u32),
            "nchar" | "nvarchar" if max_length == -1 => Some(i32::MAX as u32 / 2),
            "nchar" | "nvarchar" => Some((max_length.max(0) / 2) as u32),
            "text" => Some(i32::MAX as u32),
            "ntext" => Some(i32::MAX as u32 / 2),
            _ => None,
        };
        let generated = flag(7) || flag(8);
        tables
            .entry(format!("{schema}.{}", text(0)))
            .or_default()
            .insert(
                text(1).to_owned(),
                json!({
                    "nullable": flag(2),
                    "generated": generated,
                    "text_capacity": capacity,
                    "data_type": type_name(ty, max_length, precision, scale),
                    "has_default": has_default || generated,
                }),
            );
    }
    let keys = conn
        .query(
            "SELECT tp.name, cp.name, tr.name, cr.name
             FROM sys.foreign_key_columns k
             JOIN sys.tables tp ON tp.object_id = k.parent_object_id
             JOIN sys.schemas sp ON sp.schema_id = tp.schema_id
             JOIN sys.columns cp ON cp.object_id = k.parent_object_id AND cp.column_id = k.parent_column_id
             JOIN sys.tables tr ON tr.object_id = k.referenced_object_id
             JOIN sys.schemas sr ON sr.schema_id = tr.schema_id
             JOIN sys.columns cr ON cr.object_id = k.referenced_object_id AND cr.column_id = k.referenced_column_id
             WHERE sp.name = @P1 AND sr.name = @P1
             ORDER BY tp.name, cp.name",
            &[&schema],
        )
        .await
        .map_err(describe)?
        .into_first_result()
        .await
        .map_err(describe)?;
    let foreign_keys: Vec<Json> = keys
        .iter()
        .map(|r| {
            let text = |i: usize| r.try_get::<&str, usize>(i).ok().flatten().unwrap_or("").to_owned();
            json!({ "table": format!("{schema}.{}", text(0)), "column": text(1),
                    "references_table": format!("{schema}.{}", text(2)), "references_column": text(3) })
        })
        .collect();
    let primary = conn
        .query(
            "SELECT t.name, c.name
             FROM sys.indexes i
             JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id
             JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
             JOIN sys.tables t ON t.object_id = i.object_id
             JOIN sys.schemas s ON s.schema_id = t.schema_id
             WHERE i.is_primary_key = 1 AND s.name = @P1
             ORDER BY t.name, ic.key_ordinal",
            &[&schema],
        )
        .await
        .map_err(describe)?
        .into_first_result()
        .await
        .map_err(describe)?;
    let mut primary_keys: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in &primary {
        let text = |i: usize| {
            r.try_get::<&str, usize>(i)
                .ok()
                .flatten()
                .unwrap_or("")
                .to_owned()
        };
        primary_keys
            .entry(format!("{schema}.{}", text(0)))
            .or_default()
            .push(text(1));
    }
    Ok(
        json!({ "version": 1, "tables": tables, "foreign_keys": foreign_keys,
               "primary_keys": primary_keys })
        .to_string(),
    )
}

pub fn quote_ident(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}

pub fn quote_table(table: &str) -> String {
    let (schema, name) = table.split_once('.').unwrap_or(("dbo", table));
    format!("{}.{}", quote_ident(schema), quote_ident(name))
}

/// One select-list item that reads a column as text: ISO styles for dates
/// and times, so the engine's date parsing and the write-back agree.
pub fn select_item(column: &str, data_type: Option<&str>) -> String {
    let q = quote_ident(column);
    let base = data_type
        .unwrap_or("")
        .split('(')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let expr = match base.as_str() {
        "date" => format!("CONVERT(nvarchar(10), {q}, 23)"),
        "datetime" | "datetime2" | "smalldatetime" => format!("CONVERT(nvarchar(27), {q}, 121)"),
        "binary" | "varbinary" | "image" => format!("CONVERT(nvarchar(max), {q}, 1)"),
        _ => format!("CONVERT(nvarchar(max), {q})"),
    };
    format!("{expr} AS {q}")
}

/// Starts the source's consistent read view.
pub async fn begin_snapshot(conn: &mut Conn) -> Result<(), String> {
    execute(
        conn,
        "SET TRANSACTION ISOLATION LEVEL SNAPSHOT; BEGIN TRANSACTION",
    )
    .await
}

/// Rows of a query, pulled one at a time as COPY text lines.
pub struct Rows<'a> {
    stream: futures_util::stream::BoxStream<'a, tiberius::Result<tiberius::Row>>,
    line: Vec<u8>,
}

pub async fn rows<'a>(conn: &'a mut Conn, query: &str) -> Result<Rows<'a>, String> {
    let stream = conn.query(query, &[]).await.map_err(describe)?;
    Ok(Rows {
        stream: stream.into_row_stream().boxed(),
        line: Vec::with_capacity(4096),
    })
}

impl Rows<'_> {
    pub async fn next_line(&mut self) -> Result<Option<&[u8]>, String> {
        let Some(r) = self.stream.next().await else {
            return Ok(None);
        };
        let r = r.map_err(describe)?;
        self.line.clear();
        for i in 0..r.len() {
            if i > 0 {
                self.line.push(b'\t');
            }
            match r.try_get::<&str, usize>(i).map_err(describe)? {
                None => self.line.extend_from_slice(b"\\N"),
                Some(text) => crate::mysql::push_field(
                    &mut self.line,
                    &mysql_async::Value::Bytes(text.as_bytes().to_vec()),
                )
                .map_err(str::to_owned)?,
            }
        }
        Ok(Some(&self.line))
    }
}

/// Buffers rows for one table and inserts them 5000 at a time through one
/// JSON parameter.
pub struct Inserter {
    table: String,
    columns: Vec<String>,
    batch_rows: usize,
    pending: Vec<Option<String>>,
    rows: usize,
    pub written: u64,
}

impl Inserter {
    pub fn new(table: &str, columns: &[&str]) -> Self {
        Inserter {
            table: table.to_owned(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            batch_rows: 5000,
            pending: Vec::new(),
            rows: 0,
            written: 0,
        }
    }

    pub async fn push(&mut self, conn: &mut Conn, line: &[u8]) -> Result<(), String> {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let values = crate::mysql::split_line(line);
        if values.len() != self.columns.len() {
            return Err(format!(
                "{}: a transformed row has {} fields, expected {}",
                self.table,
                values.len(),
                self.columns.len()
            ));
        }
        for v in values {
            self.pending.push(match v {
                mysql_async::Value::Bytes(b) => Some(
                    String::from_utf8(b)
                        .map_err(|_| format!("{}: a value is not UTF-8", self.table))?,
                ),
                _ => None,
            });
        }
        self.rows += 1;
        if self.rows >= self.batch_rows {
            self.flush(conn).await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self, conn: &mut Conn) -> Result<(), String> {
        if self.rows == 0 {
            return Ok(());
        }
        // One JSON parameter per batch, expanded server-side by OPENJSON
        // (SQL Server 2016+): no 2100-parameter limit, one round trip per
        // few thousand rows. SQL Server converts the text to the column types.
        let width = self.columns.len();
        let values = std::mem::take(&mut self.pending);
        let rows: Vec<serde_json::Value> = values
            .chunks(width)
            .map(|row| serde_json::Value::from(row.to_vec()))
            .collect();
        let payload = serde_json::Value::Array(rows).to_string();
        let names: Vec<String> = self.columns.iter().map(|c| quote_ident(c)).collect();
        let with: Vec<String> = names
            .iter()
            .enumerate()
            .map(|(i, n)| format!("{n} nvarchar(max) '$[{i}]'"))
            .collect();
        let sql = format!(
            "INSERT INTO {} ({}) SELECT {} FROM OPENJSON(@P1) WITH ({})",
            quote_table(&self.table),
            names.join(", "),
            names.join(", "),
            with.join(", ")
        );
        let result = conn
            .execute(sql, &[&payload])
            .await
            .map_err(|e| format!("{}: write: {}", self.table, describe(e)))?;
        self.written += result.total();
        self.rows = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(
            is_mssql("sqlserver://u:p@h/db")
                && is_mssql("mssql://u:p@h/db")
                && !is_mssql("mysql://u@h/db")
        );
        assert_eq!(
            url_hint("sqlserver://app:s%40cret@db.internal:14330/erp").unwrap(),
            "db.internal:14330/erp as app, tls disable"
        );
        let p = parse(
            "sqlserver://app:s%40cret@db/erp?sslmode=verify-full&sslrootcert=%2Fetc%2Fca.pem",
        )
        .unwrap();
        assert_eq!(
            (p.password.as_str(), p.port, p.mode, p.root_file.as_deref()),
            ("s@cret", 1433, SslMode::VerifyFull, Some("/etc/ca.pem"))
        );
        for bad in [
            "sqlserver://app@db",
            "sqlserver://db/erp",
            "sqlserver://a:b@db/erp?sslmode=prefer",
            "sqlserver://a:b@db/erp?sslmode=verify-ca",
            "sqlserver://a:b@db/erp?TrustServerCertificate=true",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn types_and_quoting() {
        assert_eq!(type_name("nvarchar", 240, 0, 0), "nvarchar(120)");
        assert_eq!(type_name("varchar", -1, 0, 0), "varchar(max)");
        assert_eq!(type_name("decimal", 9, 14, 2), "decimal(14,2)");
        assert_eq!(quote_table("tedarik.order]s"), "[tedarik].[order]]s]");
        assert_eq!(
            select_item("d", Some("date")),
            "CONVERT(nvarchar(10), [d], 23) AS [d]"
        );
        assert!(select_item("t", Some("datetime2(7)")).contains(", 121)"));
    }

    #[test]
    fn temp_pem_is_removed() {
        let file = TempPem::write("pem").unwrap();
        let path = file.0.clone();
        assert!(path.exists());
        drop(file);
        assert!(!path.exists());
    }
}

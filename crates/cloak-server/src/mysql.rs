//! MySQL and MariaDB: connecting, the catalog, and rows as COPY text.
//!
//! The engine works on PostgreSQL COPY text lines. Rows are read over the
//! text protocol (every value arrives as its canonical text), escaped into
//! COPY text for the transformer, and the transformed line is split back
//! into values for multi-row `INSERT`s with bound parameters.
//!
//! Connection URLs are `mysql://user:pass@host:3306/database` (also
//! `mariadb://`). The database in the URL is the one read or written; a
//! job's schema name is only the label its policy uses for table names, so a
//! source database `erp` can load into a destination database `erp_test`.
//! The same `sslmode` and `sslrootcert` options as PostgreSQL apply, except
//! that `prefer` and `verify-ca` are not available: the driver either
//! requires TLS or does not use it, and cannot check a chain without the
//! host name. The default is `disable`. Trusted roots are the Mozilla set
//! built into the binary, or the pasted CA / `sslrootcert`.

use crate::tls::{Endpoint, SslMode};
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Opts, OptsBuilder, SslOpts, Value};
use serde_json::{Map, Value as Json, json};
use std::collections::BTreeMap;

pub fn is_mysql(url: &str) -> bool {
    let url = url.trim_start();
    url.starts_with("mysql://") || url.starts_with("mariadb://")
}

struct Parsed {
    opts: Opts,
    mode: SslMode,
    root_file: Option<String>,
}

fn parse(url: &str) -> Result<Parsed, String> {
    let url = url.trim();
    let url = match url.strip_prefix("mariadb://") {
        Some(rest) => format!("mysql://{rest}"),
        None => url.to_owned(),
    };
    let (base, query) = url.split_once('?').unwrap_or((&url, ""));
    let mut kept = Vec::new();
    let mut mode = SslMode::Disable;
    let mut root_file = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "sslmode" => {
                mode = match value {
                    "disable" => SslMode::Disable,
                    "require" => SslMode::Require,
                    "verify-ca" => {
                        // mysql_async 0.37 recognises a host-name mismatch only by an
                        // error text rustls no longer produces, so a chain-only check
                        // would fail anyway. Refuse it rather than pretend.
                        return Err("sslmode=verify-ca is not available for MySQL; use verify-full with a server certificate that names the host (MySQL's auto-generated certificates name none)".into());
                    }
                    "verify-full" => SslMode::VerifyFull,
                    "prefer" | "allow" => {
                        return Err("sslmode=prefer is not available for MySQL; use disable, require or verify-full".into());
                    }
                    other => return Err(format!("unsupported sslmode `{other}`")),
                }
            }
            "sslrootcert" if value != "system" && !value.is_empty() => {
                root_file = Some(crate::tls::percent_decode(value)?);
            }
            "sslrootcert" => {}
            "require_ssl" | "verify_ca" | "verify_identity" | "built_in_roots" => {
                return Err(format!("use sslmode instead of `{key}`"));
            }
            _ => kept.push(pair),
        }
    }
    let rest = if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    let opts = Opts::from_url(&rest).map_err(|e| format!("invalid connection string: {e}"))?;
    Ok(Parsed {
        opts,
        mode,
        root_file,
    })
}

/// `host:port/database as user, tls mode`, without the password.
pub fn url_hint(url: &str) -> Result<String, String> {
    let p = parse(url)?;
    let o = &p.opts;
    if o.db_name().is_none() {
        return Err(
            "the connection string must name a database: mysql://user@host:3306/database".into(),
        );
    }
    Ok(format!(
        "{}:{}/{} as {}, tls {}",
        o.ip_or_hostname(),
        o.tcp_port(),
        o.db_name().unwrap_or(""),
        o.user().unwrap_or("?"),
        p.mode.as_str()
    ))
}

pub async fn connect(endpoint: &Endpoint) -> Result<Conn, String> {
    let p = parse(&endpoint.url)?;
    let mut builder = OptsBuilder::from_opts(p.opts);
    if p.mode != SslMode::Disable {
        let mut ssl = SslOpts::default();
        // The driver's PathOrBuf is not exported; it converts from both.
        let roots = match (&endpoint.ca_pem, &p.root_file) {
            (Some(pem), _) => vec![pem.clone().into_bytes().into()],
            (None, Some(path)) => vec![std::path::PathBuf::from(path).into()],
            (None, None) => Vec::new(),
        };
        if !roots.is_empty() {
            ssl = ssl.with_root_certs(roots).with_disable_built_in_roots(true);
        }
        builder = builder.ssl_opts(ssl);
    }
    let mut conn = Conn::new(builder).await.map_err(|e| {
        let mut text = e.to_string();
        while let Some(rest) = text.strip_prefix("Input/output error: ") {
            text = rest.to_owned();
        }
        match crate::tls::explain(&text) {
            Some(hint) => format!("cannot connect: {text} ({hint})"),
            None => format!("cannot connect: {text}"),
        }
    })?;
    // Same zone on both ends, so TIMESTAMP values are not shifted.
    conn.query_drop("SET time_zone = '+00:00', NAMES utf8mb4")
        .await
        .map_err(describe)?;
    Ok(conn)
}

pub fn describe(e: mysql_async::Error) -> String {
    e.to_string()
}

pub async fn version(conn: &mut Conn) -> Result<String, String> {
    conn.query_first::<String, _>("SELECT VERSION()")
        .await
        .map_err(describe)
        .map(Option::unwrap_or_default)
}

pub async fn tls_version(conn: &mut Conn) -> Result<Option<String>, String> {
    let row: Option<(String, String)> = conn
        .query_first("SHOW SESSION STATUS LIKE 'Ssl_version'")
        .await
        .map_err(describe)?;
    Ok(row.map(|(_, v)| v).filter(|v| !v.is_empty()))
}

/// The connection's database: the only "schema" a MySQL connection offers.
pub async fn schemas(conn: &mut Conn) -> Result<Vec<String>, String> {
    let db: Option<String> = conn
        .query_first("SELECT DATABASE()")
        .await
        .map_err(describe)?;
    Ok(db.into_iter().collect())
}

/// The row-free catalog of the connection's database, in the format
/// `postgres/catalog.sql` produces, with tables keyed `label.table` and
/// column types as `COLUMN_TYPE`.
pub async fn catalog_json(conn: &mut Conn, label: &str) -> Result<String, String> {
    let schema: String = conn
        .query_first("SELECT DATABASE()")
        .await
        .map_err(describe)?
        .ok_or("the connection has no database")?;
    let schema = schema.as_str();
    type ColumnRow = (
        String,
        String,
        String,
        String,
        Option<u64>,
        Option<String>,
        String,
        Option<String>,
    );
    let rows: Vec<ColumnRow> = conn
        .exec(
            "SELECT c.TABLE_NAME, c.COLUMN_NAME, c.IS_NULLABLE, c.COLUMN_TYPE,
                    c.CHARACTER_MAXIMUM_LENGTH, c.COLUMN_DEFAULT, c.EXTRA, c.GENERATION_EXPRESSION
             FROM information_schema.COLUMNS c
             JOIN information_schema.TABLES t
               ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
             WHERE c.TABLE_SCHEMA = ? AND t.TABLE_TYPE = 'BASE TABLE'
             ORDER BY c.TABLE_NAME, c.ORDINAL_POSITION",
            (schema,),
        )
        .await
        .map_err(describe)?;
    let mut tables: BTreeMap<String, Map<String, Json>> = BTreeMap::new();
    for (table, column, nullable, column_type, max_len, default, extra, generation) in rows {
        let ty = column_type.to_ascii_lowercase();
        let base = ty.split(['(', ' ']).next().unwrap_or("");
        let text = matches!(
            base,
            "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum" | "set"
        );
        let generated = generation.as_deref().is_some_and(|g| !g.is_empty())
            || extra.to_ascii_lowercase().contains("virtual generated")
            || extra.to_ascii_lowercase().contains("stored generated");
        // MariaDB reports a NULL default of a nullable column as the text 'NULL'.
        let has_default = default.as_deref().is_some_and(|d| d != "NULL")
            || extra.to_ascii_lowercase().contains("auto_increment")
            || generated;
        tables.entry(format!("{label}.{table}")).or_default().insert(
            column,
            json!({
                "nullable": nullable == "YES",
                "generated": generated,
                "text_capacity": if text { max_len.map(|n| n.min(u32::MAX as u64)) } else { None },
                "data_type": ty,
                "has_default": has_default,
            }),
        );
    }
    let keys: Vec<(String, String, String, String)> = conn
        .exec(
            "SELECT TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
             FROM information_schema.KEY_COLUMN_USAGE
             WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME IS NOT NULL
             ORDER BY TABLE_NAME, COLUMN_NAME",
            (schema, schema),
        )
        .await
        .map_err(describe)?;
    let foreign_keys: Vec<Json> = keys
        .into_iter()
        .map(|(t, c, rt, rc)| {
            json!({ "table": format!("{label}.{t}"), "column": c,
                    "references_table": format!("{label}.{rt}"), "references_column": rc })
        })
        .collect();
    let primary: Vec<(String, String)> = conn
        .exec(
            "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE
             WHERE TABLE_SCHEMA = ? AND CONSTRAINT_NAME = 'PRIMARY'
             ORDER BY TABLE_NAME, ORDINAL_POSITION",
            (schema,),
        )
        .await
        .map_err(describe)?;
    let mut primary_keys: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (t, c) in primary {
        primary_keys
            .entry(format!("{label}.{t}"))
            .or_default()
            .push(c);
    }
    Ok(
        json!({ "version": 1, "tables": tables, "foreign_keys": foreign_keys,
               "primary_keys": primary_keys })
        .to_string(),
    )
}

pub fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// Tables are addressed in the connection's own database; the policy's
/// schema label is dropped.
pub fn quote_table(table: &str) -> String {
    quote_ident(table.split_once('.').map_or(table, |(_, name)| name))
}

/// Appends one text-protocol value to a COPY text line.
pub fn push_field(line: &mut Vec<u8>, value: &Value) -> Result<(), &'static str> {
    match value {
        Value::NULL => line.extend_from_slice(b"\\N"),
        Value::Bytes(bytes) => {
            if std::str::from_utf8(bytes).is_err() {
                return Err("a value is not UTF-8 text (binary columns need set_null or default)");
            }
            for b in bytes {
                match b {
                    b'\\' => line.extend_from_slice(b"\\\\"),
                    b'\t' => line.extend_from_slice(b"\\t"),
                    b'\n' => line.extend_from_slice(b"\\n"),
                    b'\r' => line.extend_from_slice(b"\\r"),
                    b => line.push(*b),
                }
            }
        }
        // The text protocol sends everything as bytes; other variants come
        // only from the binary protocol, which this module does not use.
        other => line.extend_from_slice(other.as_sql(true).trim_matches('\'').as_bytes()),
    }
    Ok(())
}

/// Splits a COPY text line (without its newline) into values.
pub fn split_line(line: &[u8]) -> Vec<Value> {
    line.split(|b| *b == b'\t')
        .map(|field| {
            if field == b"\\N" {
                return Value::NULL;
            }
            let mut out = Vec::with_capacity(field.len());
            let mut i = 0;
            while i < field.len() {
                if field[i] == b'\\' && i + 1 < field.len() {
                    out.push(match field[i + 1] {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'b' => 8,
                        b'f' => 12,
                        b'v' => 11,
                        other => other,
                    });
                    i += 2;
                } else {
                    out.push(field[i]);
                    i += 1;
                }
            }
            Value::Bytes(out)
        })
        .collect()
}

/// Buffers rows for one table and inserts them in multi-row statements.
pub struct Inserter {
    table: String,
    columns: Vec<String>,
    batch_rows: usize,
    pending: Vec<Value>,
    rows: usize,
    pub written: u64,
}

impl Inserter {
    pub fn new(table: &str, columns: &[&str]) -> Self {
        // At most 65535 placeholders per statement; 1000 rows keeps packets small.
        let batch_rows = (60_000 / columns.len().max(1)).clamp(1, 1000);
        Inserter {
            table: table.to_owned(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            batch_rows,
            pending: Vec::new(),
            rows: 0,
            written: 0,
        }
    }

    pub async fn push(&mut self, conn: &mut Conn, line: &[u8]) -> Result<(), String> {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let values = split_line(line);
        if values.len() != self.columns.len() {
            return Err(format!(
                "{}: a transformed row has {} fields, expected {}",
                self.table,
                values.len(),
                self.columns.len()
            ));
        }
        self.pending.extend(values);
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
        let row = format!("({})", vec!["?"; self.columns.len()].join(", "));
        let sql = format!(
            "INSERT INTO {} ({}) VALUES {}",
            quote_table(&self.table),
            self.columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", "),
            vec![row.as_str(); self.rows].join(", ")
        );
        let values = std::mem::take(&mut self.pending);
        conn.exec_drop(sql, mysql_async::Params::Positional(values))
            .await
            .map_err(|e| format!("{}: write: {}", self.table, describe(e)))?;
        self.written += conn.affected_rows();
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
            is_mysql("mysql://u@h/db")
                && is_mysql("mariadb://u@h/db")
                && !is_mysql("postgres://u@h/db")
        );
        assert_eq!(
            url_hint("mysql://app:s3cret@db.internal:3307/erp").unwrap(),
            "db.internal:3307/erp as app, tls disable"
        );
        assert_eq!(
            url_hint("mariadb://app@db/erp?sslmode=verify-full&sslrootcert=%2Fetc%2Fca.pem")
                .unwrap(),
            "db:3306/erp as app, tls verify-full"
        );
        assert!(
            url_hint("mysql://app@db/erp?sslmode=prefer")
                .unwrap_err()
                .contains("prefer")
        );
        assert!(
            url_hint("mysql://app@db/erp?sslmode=verify-ca")
                .unwrap_err()
                .contains("verify-full")
        );
        assert!(url_hint("mysql://app@db/erp?require_ssl=true").is_err());
        assert!(url_hint("mysql://app@db").is_err());
    }

    #[test]
    fn copy_text_round_trip() {
        let mut line = Vec::new();
        let values = [
            Value::Bytes(b"a\tb\\c\nd".to_vec()),
            Value::NULL,
            Value::Bytes(b"12.50".to_vec()),
            Value::Bytes("Çorum".as_bytes().to_vec()),
        ];
        for (i, v) in values.iter().enumerate() {
            if i > 0 {
                line.push(b'\t');
            }
            push_field(&mut line, v).unwrap();
        }
        assert_eq!(line, b"a\\tb\\\\c\\nd\t\\N\t12.50\t\xc3\x87orum");
        assert_eq!(split_line(&line), values);
        assert!(push_field(&mut Vec::new(), &Value::Bytes(vec![0xff, 0xfe])).is_err());
    }

    #[test]
    fn quoting() {
        assert_eq!(quote_table("stok.urun`ler"), "`urun``ler`");
    }
}

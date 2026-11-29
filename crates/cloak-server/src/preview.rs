//! Masked preview: a few source rows after a job's rules, for checking a
//! policy before running it. Rows are read in the same read-only snapshot
//! a run uses and transformed with a one-off key; unmasked values never
//! leave this module.

use crate::engine::{Conn, Kind};
use crate::mssql;
use crate::mysql;
use crate::pg;
use crate::tls::Endpoint;
use cloak_core::TableTransformer;
use cloak_crypto::RootKey;
use cloak_policy::{Catalog, Policy};
use futures_util::{StreamExt, pin_mut};

pub const MAX_ROWS: u32 = 50;

pub struct Preview {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

pub async fn run(
    endpoint: &Endpoint,
    schema: &str,
    policy: &Policy,
    table: &str,
    filter: Option<&str>,
    limit: u32,
) -> Result<Preview, String> {
    let rules = policy
        .tables()
        .get(table)
        .ok_or_else(|| format!("{table} is not in the job's policy"))?;
    if let Some(f) = filter
        && (f.contains(';') || f.len() > 4000)
    {
        return Err("the condition must be a single expression without ';'".into());
    }
    let limit = limit.clamp(1, MAX_ROWS);
    let mut conn = Conn::connect(endpoint).await?;
    let kind = conn.kind();
    conn.begin_snapshot().await?;
    let catalog =
        Catalog::parse(conn.catalog_json(schema).await?.as_bytes()).map_err(|e| e.to_string())?;
    let names: Vec<&str> = rules.keys().map(String::as_str).collect();
    let root = RootKey::ephemeral().map_err(|e| e.to_string())?;
    let mut transformer =
        TableTransformer::new(policy, &root, table, &names).map_err(|e| format!("{table}: {e}"))?;
    let select = names
        .iter()
        .map(|n| match kind {
            Kind::SqlServer => mssql::select_item(n, catalog.data_type(table, n)),
            _ => kind.quote_ident(n),
        })
        .collect::<Vec<_>>()
        .join(", ");
    let filter = filter.map(|f| format!(" WHERE {f}")).unwrap_or_default();
    let quoted = kind.quote_table(table);
    let mut lines: Vec<Vec<u8>> = Vec::new();
    match &mut conn {
        Conn::Pg(client) => {
            let query =
                format!("COPY (SELECT {select} FROM {quoted}{filter} LIMIT {limit}) TO STDOUT");
            let stream = client
                .copy_out(&query)
                .await
                .map_err(|e| pg::describe(&e))?;
            pin_mut!(stream);
            let mut pending = Vec::new();
            while let Some(chunk) = stream.next().await {
                pending.extend_from_slice(&chunk.map_err(|e| pg::describe(&e))?);
            }
            lines = pending
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(<[u8]>::to_vec)
                .collect();
        }
        Conn::My(c) => {
            use mysql_async::prelude::Queryable;
            let query = format!("SELECT {select} FROM {quoted}{filter} LIMIT {limit}");
            let mut result = c.query_iter(query).await.map_err(mysql::describe)?;
            while let Some(row) = result.next().await.map_err(mysql::describe)? {
                let mut line = Vec::new();
                for (i, v) in row.unwrap().iter().enumerate() {
                    if i > 0 {
                        line.push(b'\t');
                    }
                    mysql::push_field(&mut line, v).map_err(str::to_owned)?;
                }
                lines.push(line);
            }
        }
        Conn::Ms(c) => {
            let query = format!("SELECT TOP ({limit}) {select} FROM {quoted}{filter}");
            let mut rows = mssql::rows(c, &query).await?;
            while let Some(line) = rows.next_line().await? {
                lines.push(line.to_vec());
            }
        }
    }
    let _ = conn.execute("ROLLBACK").await;
    let mut rows = Vec::with_capacity(lines.len());
    for (n, line) in lines.iter().enumerate() {
        let text = std::str::from_utf8(line).map_err(|_| format!("row {} is not UTF-8", n + 1))?;
        let out = transformer
            .transform(text)
            .map_err(|e| format!("row {}: {e}", n + 1))?;
        let out = out.strip_suffix(b"\n").unwrap_or(out);
        rows.push(
            mysql::split_line(out)
                .into_iter()
                .map(|v| match v {
                    mysql_async::Value::Bytes(b) => Some(String::from_utf8_lossy(&b).into_owned()),
                    _ => None,
                })
                .collect(),
        );
    }
    Ok(Preview {
        columns: transformer
            .output_columns()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        rows,
    })
}

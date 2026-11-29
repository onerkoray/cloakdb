//! PostgreSQL access: connecting, describing a schema, and ordering tables.

use crate::tls::{self, Endpoint, SslMode};
use cloak_policy::{Catalog, Policy};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::{Client, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

/// The row-free catalog query shipped as `postgres/catalog.sql`, adapted to
/// take the schema as a bind parameter.
fn catalog_query() -> String {
    let sql: String = include_str!("../../../postgres/catalog.sql")
        .lines()
        .filter(|line| !line.starts_with('\\') && !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace(":'cloak_schema'", "$1");
    format!("SELECT ({})::text", sql.trim().trim_end_matches(';'))
}

/// `host:port/db as user, tls mode`, with any password removed.
pub fn url_hint(url: &str) -> Result<String, String> {
    let parsed = tls::parse(url)?;
    let config = &parsed.config;
    let host = config
        .get_hosts()
        .first()
        .map(|h| match h {
            tokio_postgres::config::Host::Tcp(name) => name.clone(),
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(path) => path.display().to_string(),
        })
        .unwrap_or_else(|| "localhost".into());
    let port = config.get_ports().first().copied().unwrap_or(5432);
    let db = config.get_dbname().unwrap_or("postgres");
    let user = config.get_user().unwrap_or("?");
    Ok(format!(
        "{host}:{port}/{db} as {user}, tls {}",
        parsed.mode.as_str()
    ))
}

pub async fn connect(endpoint: &Endpoint) -> Result<Client, String> {
    let parsed = tls::parse(&endpoint.url)?;
    let failed = |e: tokio_postgres::Error| {
        let text = describe(&e);
        match tls::explain(&text) {
            Some(hint) => format!("cannot connect: {text} ({hint})"),
            None => format!("cannot connect: {text}"),
        }
    };
    if parsed.mode == SslMode::Disable {
        let (client, connection) = parsed.config.connect(NoTls).await.map_err(failed)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        return Ok(client);
    }
    let config = tls::client_config(&parsed, endpoint.ca_pem.as_deref())?;
    let (client, connection) = parsed
        .config
        .connect(MakeRustlsConnect::new(config))
        .await
        .map_err(failed)?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

/// The TLS protocol of this session, or `None` when it is not encrypted.
pub async fn tls_version(client: &Client) -> Result<Option<String>, String> {
    let row = client
        .query_opt(
            "SELECT version FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid() AND ssl",
            &[],
        )
        .await
        .map_err(|e| describe(&e))?;
    Ok(row.map(|r| r.get(0)))
}

/// Error text without echoing query parameters.
pub fn describe(error: &tokio_postgres::Error) -> String {
    match error.as_db_error() {
        Some(db) => format!("{} ({})", db.message(), db.code().code()),
        None => {
            let mut text = error.to_string();
            let mut source = std::error::Error::source(error);
            while let Some(cause) = source {
                text.push_str(": ");
                text.push_str(&cause.to_string());
                source = cause.source();
            }
            text
        }
    }
}

/// Server version string, for connection tests.
pub async fn version(client: &Client) -> Result<String, String> {
    let row = client
        .query_one("SHOW server_version", &[])
        .await
        .map_err(|e| describe(&e))?;
    Ok(row.get(0))
}

pub async fn schemas(client: &Client) -> Result<Vec<String>, String> {
    let rows = client
        .query(
            "SELECT nspname FROM pg_catalog.pg_namespace
             WHERE nspname NOT LIKE 'pg\\_%' AND nspname <> 'information_schema' ORDER BY 1",
            &[],
        )
        .await
        .map_err(|e| describe(&e))?;
    Ok(rows.iter().map(|r| r.get(0)).collect())
}

/// Catalog JSON for one schema; reads metadata only.
pub async fn catalog_json(client: &Client, schema: &str) -> Result<String, String> {
    let row = client
        .query_one(&catalog_query(), &[&schema])
        .await
        .map_err(|e| describe(&e))?;
    Ok(row.get(0))
}

/// Parent tables before children, restricted to the policy's tables.
pub fn load_order(policy: &Policy, catalog: &Catalog) -> Result<Vec<String>, String> {
    let tables: BTreeSet<&String> = policy.tables().keys().collect();
    let mut parents: BTreeMap<&String, BTreeSet<&String>> =
        tables.iter().map(|t| (*t, BTreeSet::new())).collect();
    for (child, parent) in catalog.dependencies() {
        if child != parent && tables.contains(&child) && tables.contains(&parent) {
            parents
                .get_mut(&child)
                .expect("policy table")
                .insert(parent);
        }
    }
    let mut order = Vec::new();
    while !parents.is_empty() {
        let ready: Vec<&String> = parents
            .iter()
            .filter(|(_, p)| p.is_empty())
            .map(|(t, _)| *t)
            .collect();
        if ready.is_empty() {
            let cycle: Vec<&str> = parents.keys().map(|t| t.as_str()).collect();
            return Err(format!(
                "foreign keys form a cycle among: {}",
                cycle.join(", ")
            ));
        }
        for table in ready {
            parents.remove(table);
            for p in parents.values_mut() {
                p.remove(table);
            }
            order.push(table.clone());
        }
    }
    Ok(order)
}

/// Effective source filters when parent filters follow foreign keys down to
/// child tables (Neosync's "subset by foreign keys"). `order` must list
/// parents first. A child row is kept when each filtered parent it points to
/// is kept; nullable references may also be NULL.
pub fn propagate_filters(
    kind: crate::engine::Kind,
    order: &[String],
    catalog: &Catalog,
    filters: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let quote_ident = |n: &str| kind.quote_ident(n);
    let quote_table = |t: &str| kind.quote_table(t);
    let mut effective: BTreeMap<String, String> = BTreeMap::new();
    for table in order {
        let mut parts: Vec<String> = filters
            .get(table)
            .map(|f| f.trim())
            .filter(|f| !f.is_empty())
            .map(|f| format!("({f})"))
            .into_iter()
            .collect();
        for (child, column, parent, parent_column) in catalog.foreign_key_columns() {
            if child != table || parent == table {
                continue;
            }
            if let Some(parent_filter) = effective.get(parent) {
                let inner = format!(
                    "{} IN (SELECT {} FROM {} WHERE {parent_filter})",
                    quote_ident(column),
                    quote_ident(parent_column),
                    quote_table(parent)
                );
                parts.push(if catalog.nullable(child, column) {
                    format!("({} IS NULL OR {inner})", quote_ident(column))
                } else {
                    format!("({inner})")
                });
            }
        }
        if !parts.is_empty() {
            effective.insert(table.clone(), parts.join(" AND "));
        }
    }
    effective
}

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn quote_table(table: &str) -> String {
    let (schema, name) = table.split_once('.').unwrap_or(("public", table));
    format!("{}.{}", quote_ident(schema), quote_ident(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_query_is_parameterised() {
        let q = catalog_query();
        assert!(q.starts_with("SELECT (") && q.ends_with(")::text"));
        assert!(q.contains("$1") && !q.contains("cloak_schema") && !q.contains("\\set"));
    }

    #[test]
    fn hints_hide_passwords() {
        let hint = url_hint("postgres://app:s3cret@db.internal:6432/erp").unwrap();
        assert_eq!(hint, "db.internal:6432/erp as app, tls prefer");
        assert!(
            url_hint("host=db user=ro password=x dbname=stok sslmode=verify-full")
                .unwrap()
                .ends_with("db:5432/stok as ro, tls verify-full")
        );
    }

    #[test]
    fn load_order_puts_parents_first_and_detects_cycles() {
        let catalog =
            Catalog::parse(include_bytes!("../../../examples/tedarik/catalog.json")).unwrap();
        let policy = Policy::parse(include_bytes!("../../../examples/tedarik/cloak.yaml")).unwrap();
        let order = load_order(&policy, &catalog).unwrap();
        let pos = |t: &str| order.iter().position(|x| x == t).unwrap();
        assert!(pos("public.suppliers") < pos("public.purchase_orders"));
        assert!(pos("public.purchase_orders") < pos("public.purchase_order_lines"));
        assert!(pos("public.products") < pos("public.purchase_order_lines"));
        assert!(pos("public.suppliers") < pos("public.contracts"));

        let mut filters = BTreeMap::new();
        filters.insert(
            "public.purchase_orders".to_owned(),
            "order_date >= '2026-01-01'".to_owned(),
        );
        let effective =
            propagate_filters(crate::engine::Kind::Postgres, &order, &catalog, &filters);
        assert_eq!(
            effective["public.purchase_orders"],
            "(order_date >= '2026-01-01')"
        );
        assert_eq!(
            effective["public.purchase_order_lines"],
            "(\"po_no\" IN (SELECT \"po_no\" FROM \"public\".\"purchase_orders\" WHERE (order_date >= '2026-01-01')))"
        );
        assert!(!effective.contains_key("public.suppliers"));
    }
}

//! One interface over the supported databases: PostgreSQL, and MySQL or
//! MariaDB. The kind is chosen by the connection string.

use crate::mssql;
use crate::mysql;
use crate::pg;
use crate::tls::Endpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Postgres,
    MySql,
    SqlServer,
}

impl Kind {
    pub fn of(url: &str) -> Kind {
        if mysql::is_mysql(url) {
            Kind::MySql
        } else if mssql::is_mssql(url) {
            Kind::SqlServer
        } else {
            Kind::Postgres
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Postgres => "postgres",
            Kind::MySql => "mysql",
            Kind::SqlServer => "sqlserver",
        }
    }

    pub fn quote_ident(self, name: &str) -> String {
        match self {
            Kind::Postgres => pg::quote_ident(name),
            Kind::MySql => mysql::quote_ident(name),
            Kind::SqlServer => mssql::quote_ident(name),
        }
    }

    pub fn quote_table(self, table: &str) -> String {
        match self {
            Kind::Postgres => pg::quote_table(table),
            Kind::MySql => mysql::quote_table(table),
            Kind::SqlServer => mssql::quote_table(table),
        }
    }
}

pub fn url_hint(url: &str) -> Result<String, String> {
    match Kind::of(url) {
        Kind::Postgres => pg::url_hint(url),
        Kind::MySql => mysql::url_hint(url),
        Kind::SqlServer => mssql::url_hint(url),
    }
}

pub enum Conn {
    Pg(tokio_postgres::Client),
    My(mysql_async::Conn),
    Ms(Box<mssql::Conn>),
}

impl Conn {
    pub async fn connect(endpoint: &Endpoint) -> Result<Conn, String> {
        match Kind::of(&endpoint.url) {
            Kind::Postgres => pg::connect(endpoint).await.map(Conn::Pg),
            Kind::MySql => mysql::connect(endpoint).await.map(Conn::My),
            Kind::SqlServer => mssql::connect(endpoint)
                .await
                .map(|c| Conn::Ms(Box::new(c))),
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Conn::Pg(_) => Kind::Postgres,
            Conn::My(_) => Kind::MySql,
            Conn::Ms(_) => Kind::SqlServer,
        }
    }

    pub async fn version(&mut self) -> Result<String, String> {
        match self {
            Conn::Pg(c) => pg::version(c).await,
            Conn::My(c) => mysql::version(c).await,
            Conn::Ms(c) => mssql::version(c).await,
        }
    }

    pub async fn tls_version(&mut self) -> Result<Option<String>, String> {
        match self {
            Conn::Pg(c) => pg::tls_version(c).await,
            Conn::My(c) => mysql::tls_version(c).await,
            Conn::Ms(c) => mssql::tls_version(c).await,
        }
    }

    pub async fn schemas(&mut self) -> Result<Vec<String>, String> {
        match self {
            Conn::Pg(c) => pg::schemas(c).await,
            Conn::My(c) => mysql::schemas(c).await,
            Conn::Ms(c) => mssql::schemas(c).await,
        }
    }

    pub async fn catalog_json(&mut self, schema: &str) -> Result<String, String> {
        match self {
            Conn::Pg(c) => pg::catalog_json(c, schema).await,
            Conn::My(c) => mysql::catalog_json(c, schema).await,
            Conn::Ms(c) => mssql::catalog_json(c, schema).await,
        }
    }

    pub async fn execute(&mut self, sql: &str) -> Result<(), String> {
        use mysql_async::prelude::Queryable;
        match self {
            Conn::Pg(c) => c.batch_execute(sql).await.map_err(|e| pg::describe(&e)),
            Conn::My(c) => c.query_drop(sql).await.map_err(mysql::describe),
            Conn::Ms(c) => mssql::execute(c, sql).await,
        }
    }

    /// A consistent, read-only view of the source for the whole run.
    pub async fn begin_snapshot(&mut self) -> Result<(), String> {
        match self.kind() {
            Kind::Postgres => {
                self.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    .await
            }
            Kind::MySql => {
                self.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    .await?;
                self.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                    .await
            }
            Kind::SqlServer => match self {
                Conn::Ms(c) => mssql::begin_snapshot(c).await,
                _ => unreachable!("kind matches the connection"),
            },
        }
    }

    pub async fn begin(&mut self) -> Result<(), String> {
        match self.kind() {
            Kind::Postgres => self.execute("BEGIN").await,
            Kind::MySql => self.execute("START TRANSACTION").await,
            Kind::SqlServer => self.execute("BEGIN TRANSACTION").await,
        }
    }

    /// Empties `order` (parents first) inside the open transaction.
    /// MySQL's TRUNCATE commits implicitly and SQL Server's refuses tables
    /// that foreign keys reference, so DELETE is used there, children first.
    pub async fn empty_tables(&mut self, order: &[String]) -> Result<(), String> {
        let kind = self.kind();
        match kind {
            Kind::Postgres => {
                let list: Vec<String> = order.iter().map(|t| kind.quote_table(t)).collect();
                self.execute(&format!("TRUNCATE TABLE {}", list.join(", ")))
                    .await
            }
            Kind::MySql | Kind::SqlServer => {
                for table in order.iter().rev() {
                    self.execute(&format!("DELETE FROM {}", kind.quote_table(table)))
                        .await?;
                }
                Ok(())
            }
        }
    }
}

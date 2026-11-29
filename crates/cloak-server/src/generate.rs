//! Synthetic data from the schema, for environments that have no source:
//! a new developer database, a demo, a load test.
//!
//! A generate job reads nothing but the destination's catalog. Each table in
//! the policy gets the requested number of rows, parents first:
//!
//! * primary-key columns that are not foreign keys get sequential values
//!   (`SUP-000001` for text, `1, 2, …` for integers), so keys are unique;
//! * foreign-key columns take values the parent table was just given, so
//!   every reference resolves; composite keys are de-duplicated;
//! * the column's rule, when it says what a value should be, is used:
//!   `default` leaves the column to the database, `set_null` writes NULL,
//!   `constant` and `categorical` write their values, `fake` uses the
//!   dictionaries;
//! * every other column gets a value of its type: numbers within the
//!   column's precision, dates in 2024-2025, text from the dictionaries cut
//!   to the column's length, NULL in about one row in ten when nullable.
//!
//! Unique constraints other than the primary key and CHECK constraints are
//! not known to the catalog; a table with them may need `categorical` or
//! `constant` rules.

use cloak_crypto::RootKey;
use cloak_faker::{FakeKind, Faker};
use cloak_policy::{Catalog, ColumnInfo, Policy, Rule};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MAX_ROWS: u64 = 1_000_000;

/// SplitMix64: small, fast and good enough for test data.
pub struct Rng(u64);

impl Rng {
    pub fn seeded() -> Result<Self, String> {
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
        Ok(Rng(u64::from_le_bytes(seed)))
    }

    #[cfg(test)]
    pub fn from_seed(seed: u64) -> Self {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (n > 0).
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

enum Gen {
    Null,
    Constant(String),
    Pick(Vec<String>),
    Fake(Faker, usize),
    /// Sequential key: text with a prefix, or an integer.
    Sequence {
        prefix: Option<String>,
        width: usize,
    },
    Parent {
        table: String,
        column: String,
    },
    Int {
        lo: i64,
        hi: i64,
    },
    Decimal {
        max: u64,
        scale: u32,
    },
    Bool {
        numeric: bool,
    },
    Date,
    Timestamp,
    Time,
    Uuid,
    Json,
    Text {
        capacity: usize,
        faker: Faker,
    },
}

struct Column {
    name: String,
    generator: Gen,
    nullable: bool,
}

pub struct TablePlan {
    pub table: String,
    pub rows: u64,
    columns: Vec<Column>,
    primary: Vec<usize>,
}

impl TablePlan {
    pub fn columns(&self) -> Vec<&str> {
        self.columns.iter().map(|c| c.name.as_str()).collect()
    }
}

fn base_type(data_type: Option<&str>) -> String {
    data_type
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .split(['(', ' '])
        .next()
        .unwrap_or("")
        .to_owned()
}

/// `(p, s)` of `numeric(p,s)`.
fn precision(data_type: &str) -> Option<(u32, u32)> {
    let inner = data_type.split_once('(')?.1.split_once(')')?.0;
    let mut parts = inner.split(',').map(|p| p.trim().parse::<u32>().ok());
    let p = parts.next()??;
    let s = parts.next().flatten().unwrap_or(0);
    Some((p, s))
}

/// Values of a MySQL `enum('a','b')`.
fn enum_values(data_type: &str) -> Vec<String> {
    let Some(inner) = data_type
        .split_once('(')
        .and_then(|(_, r)| r.rsplit_once(')'))
        .map(|(i, _)| i)
    else {
        return Vec::new();
    };
    inner
        .split("','")
        .map(|v| v.trim_matches('\'').replace("''", "'"))
        .collect()
}

fn type_gen(
    root: &RootKey,
    table: &str,
    column: &str,
    info: &ColumnInfo<'_>,
) -> Result<Gen, String> {
    let ty = info.data_type.unwrap_or("");
    let base = base_type(info.data_type);
    let digits = |p: u32| {
        if p >= 19 {
            u64::MAX / 10
        } else {
            10u64.pow(p) - 1
        }
    };
    Ok(match base.as_str() {
        "smallint" | "tinyint" => Gen::Int { lo: 1, hi: 100 },
        "integer" | "int" | "mediumint" | "bigint" | "serial" | "bigserial" => {
            Gen::Int { lo: 1, hi: 100_000 }
        }
        "numeric" | "decimal" => {
            let (p, s) = precision(ty).unwrap_or((12, 2));
            Gen::Decimal {
                max: digits(p.saturating_sub(s)).min(99_999),
                scale: s.min(6),
            }
        }
        "real" | "double" | "float" | "money" | "smallmoney" => Gen::Decimal {
            max: 9_999,
            scale: 2,
        },
        "boolean" | "bool" => Gen::Bool { numeric: false },
        "bit" => Gen::Bool { numeric: true },
        "date" => Gen::Date,
        "timestamp" | "datetime" | "datetime2" | "smalldatetime" | "datetimeoffset" => {
            Gen::Timestamp
        }
        "time" => Gen::Time,
        "uuid" | "uniqueidentifier" => Gen::Uuid,
        "json" | "jsonb" => Gen::Json,
        "enum" | "set" => {
            let values = enum_values(ty);
            if values.is_empty() {
                return Err(format!("{table}.{column}: cannot read the values of {ty}"));
            }
            Gen::Pick(values)
        }
        _ if info.text_capacity.is_some() => Gen::Text {
            capacity: info.text_capacity.unwrap_or(40).min(60) as usize,
            faker: Faker::new(root, &format!("{table}.{column}"), FakeKind::Text),
        },
        _ if info.nullable => Gen::Null,
        _ => {
            return Err(format!(
                "{table}.{column}: no generator for type {ty}; give it a default, constant or categorical rule"
            ));
        }
    })
}

/// Plans every table of the policy, in `order` (parents first).
pub fn plan(
    policy: &Policy,
    catalog: &Catalog,
    order: &[String],
    rows: &BTreeMap<String, u64>,
    default_rows: u64,
    root: &RootKey,
) -> Result<Vec<TablePlan>, String> {
    let parents: HashMap<(&str, &str), (&str, &str)> = catalog
        .foreign_key_columns()
        .map(|(t, c, pt, pc)| ((t, c), (pt, pc)))
        .collect();
    let mut plans = Vec::new();
    for table in order {
        let rules = &policy.tables()[table];
        let primary = catalog.primary_key(table);
        let mut columns = Vec::new();
        let mut primary_index = Vec::new();
        for (name, rule) in rules {
            let info = catalog
                .column(table, name)
                .ok_or_else(|| format!("{table}.{name} is not in the schema"))?;
            if info.generated || *rule == Rule::Default {
                continue;
            }
            let is_key = primary.contains(name);
            let generator = if let Some((pt, pc)) = parents.get(&(table.as_str(), name.as_str())) {
                if !policy.tables().contains_key(*pt) {
                    return Err(format!(
                        "{table}.{name} references {pt}, which is not generated; add {pt} to the job"
                    ));
                }
                Gen::Parent {
                    table: (*pt).to_owned(),
                    column: (*pc).to_owned(),
                }
            } else if is_key {
                let base = base_type(info.data_type);
                if info.text_capacity.is_some() {
                    let prefix: String = name
                        .chars()
                        .filter(char::is_ascii_alphabetic)
                        .take(3)
                        .collect::<String>()
                        .to_ascii_uppercase();
                    let capacity = info.text_capacity.unwrap_or(16) as usize;
                    let width = capacity.saturating_sub(prefix.len() + 1).clamp(1, 6);
                    Gen::Sequence {
                        prefix: (capacity >= prefix.len() + 2).then_some(prefix),
                        width,
                    }
                } else if matches!(
                    base.as_str(),
                    "smallint"
                        | "tinyint"
                        | "integer"
                        | "int"
                        | "mediumint"
                        | "bigint"
                        | "numeric"
                        | "decimal"
                ) {
                    Gen::Sequence {
                        prefix: None,
                        width: 0,
                    }
                } else {
                    type_gen(root, table, name, &info)?
                }
            } else {
                match rule {
                    Rule::SetNull => Gen::Null,
                    Rule::Constant { value } => Gen::Constant(value.clone()),
                    Rule::Categorical { values, .. } => Gen::Pick(values.clone()),
                    Rule::Fake { kind, domain } => {
                        let faker = Faker::new(root, domain, kind.to_faker());
                        let cap = info.text_capacity.unwrap_or(60).min(120) as usize;
                        Gen::Fake(faker, cap)
                    }
                    _ => type_gen(root, table, name, &info)?,
                }
            };
            if is_key {
                primary_index.push(columns.len());
            }
            columns.push(Column {
                name: name.clone(),
                generator,
                nullable: info.nullable && !is_key,
            });
        }
        let wanted = rows.get(table).copied().unwrap_or(default_rows);
        if wanted > MAX_ROWS {
            return Err(format!("{table}: at most {MAX_ROWS} rows per table"));
        }
        plans.push(TablePlan {
            table: table.clone(),
            rows: wanted,
            columns,
            primary: primary_index,
        });
    }
    Ok(plans)
}

/// Generated values of referenced columns, for children to draw from.
#[derive(Default)]
pub struct Keys(HashMap<(String, String), Vec<String>>);

fn cut(text: &str, capacity: usize) -> String {
    text.chars().take(capacity).collect()
}

fn civil(days: i64) -> (i64, u32, u32) {
    // Days since 1970-01-01 to a civil date (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn value(
    generator: &Gen,
    index: u64,
    rng: &mut Rng,
    keys: &Keys,
) -> Result<Option<String>, String> {
    Ok(Some(match generator {
        Gen::Null => return Ok(None),
        Gen::Constant(v) => v.clone(),
        Gen::Pick(values) => values[rng.below(values.len() as u64) as usize].clone(),
        Gen::Fake(faker, cap) => cut(&faker.apply(&rng.next().to_le_bytes().repeat(8)), *cap),
        Gen::Sequence {
            prefix: Some(p),
            width,
        } => format!("{p}-{:0width$}", index + 1, width = *width),
        Gen::Sequence {
            prefix: None,
            width,
        } if *width > 0 => format!("{:0width$}", index + 1, width = *width),
        Gen::Sequence { .. } => (index + 1).to_string(),
        Gen::Parent { table, column } => {
            let pool = keys
                .0
                .get(&(table.clone(), column.clone()))
                .filter(|p| !p.is_empty())
                .ok_or_else(|| format!("{table} has no rows to reference"))?;
            pool[rng.below(pool.len() as u64) as usize].clone()
        }
        Gen::Int { lo, hi } => (lo + rng.below((hi - lo + 1) as u64) as i64).to_string(),
        Gen::Decimal { max, scale } => {
            let whole = rng.below(max + 1);
            if *scale == 0 {
                whole.to_string()
            } else {
                let frac = rng.below(10u64.pow(*scale));
                format!("{whole}.{frac:0width$}", width = *scale as usize)
            }
        }
        Gen::Bool { numeric: true } => rng.below(2).to_string(),
        Gen::Bool { numeric: false } => if rng.below(2) == 0 { "f" } else { "t" }.to_owned(),
        Gen::Date | Gen::Timestamp => {
            // 2024-01-01 is day 19723.
            let (y, m, d) = civil(19_723 + rng.below(731) as i64);
            if matches!(generator, Gen::Date) {
                format!("{y:04}-{m:02}-{d:02}")
            } else {
                let s = rng.below(86_400);
                format!(
                    "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
                    s / 3600,
                    s / 60 % 60,
                    s % 60
                )
            }
        }
        Gen::Time => {
            let s = rng.below(86_400);
            format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
        }
        Gen::Uuid => {
            let (a, b) = (rng.next(), rng.next());
            let h = format!("{a:016x}{b:016x}");
            format!(
                "{}-{}-4{}-a{}-{}",
                &h[0..8],
                &h[8..12],
                &h[13..16],
                &h[17..20],
                &h[20..32]
            )
        }
        Gen::Json => "{}".to_owned(),
        Gen::Text { capacity, faker } => {
            if *capacity < 4 {
                (0..*capacity)
                    .map(|_| (b'A' + rng.below(26) as u8) as char)
                    .collect()
            } else {
                let budget = (*capacity).min(8 + rng.below(32) as usize);
                let text = faker.apply(
                    &vec![b'x'; budget]
                        .iter()
                        .zip(rng.next().to_le_bytes().iter().cycle())
                        .map(|(a, b)| a ^ (b & 1))
                        .collect::<Vec<u8>>(),
                );
                cut(&text, *capacity)
            }
        }
    }))
}

/// Generates the rows of one table as COPY text lines, records the values
/// children will reference, and returns how many rows were made (fewer than
/// planned only when a composite key ran out of distinct combinations).
pub fn rows(
    plan: &TablePlan,
    rng: &mut Rng,
    keys: &mut Keys,
    referenced: &HashSet<(String, String)>,
    mut emit: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, String> {
    let mut seen: HashSet<Vec<String>> = HashSet::new();
    let mut kept: Vec<(usize, Vec<String>)> = plan
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| referenced.contains(&(plan.table.clone(), c.name.clone())))
        .map(|(i, _)| (i, Vec::new()))
        .collect();
    let mut line = Vec::with_capacity(256);
    let mut made = 0u64;
    let mut misses = 0u32;
    while made < plan.rows {
        let mut values = Vec::with_capacity(plan.columns.len());
        for column in &plan.columns {
            let v = if column.nullable
                && !matches!(column.generator, Gen::Null)
                && rng.below(10) == 0
            {
                None
            } else {
                value(&column.generator, made, rng, keys)
                    .map_err(|e| format!("{}.{}: {e}", plan.table, column.name))?
            };
            values.push(v);
        }
        if plan.primary.len() > 1 {
            let key: Vec<String> = plan
                .primary
                .iter()
                .map(|i| values[*i].clone().unwrap_or_default())
                .collect();
            if !seen.insert(key) {
                misses += 1;
                if misses > 1000 {
                    break;
                }
                continue;
            }
        }
        line.clear();
        for (i, v) in values.iter().enumerate() {
            if i > 0 {
                line.push(b'\t');
            }
            match v {
                None => line.extend_from_slice(b"\\N"),
                Some(text) => crate::mysql::push_field(
                    &mut line,
                    &mysql_async::Value::Bytes(text.as_bytes().to_vec()),
                )
                .map_err(str::to_owned)?,
            }
        }
        line.push(b'\n');
        emit(&line)?;
        for (i, store) in &mut kept {
            if let Some(v) = &values[*i] {
                store.push(v.clone());
            }
        }
        made += 1;
    }
    for (i, store) in kept {
        keys.0
            .insert((plan.table.clone(), plan.columns[i].name.clone()), store);
    }
    Ok(made)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = r#"{"version":1,"tables":{
        "s.parents":{"code":{"nullable":false,"generated":false,"text_capacity":12,"data_type":"character varying(12)"},
                     "name":{"nullable":false,"generated":false,"text_capacity":40,"data_type":"character varying(40)"},
                     "amount":{"nullable":true,"generated":false,"text_capacity":null,"data_type":"numeric(7,2)"},
                     "kind":{"nullable":false,"generated":false,"text_capacity":10,"data_type":"character varying(10)"},
                     "made_at":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"timestamp without time zone","has_default":true}},
        "s.children":{"code":{"nullable":false,"generated":false,"text_capacity":12,"data_type":"character varying(12)"},
                      "line":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"integer"},
                      "day":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"date"}}},
        "foreign_keys":[{"table":"s.children","column":"code","references_table":"s.parents","references_column":"code"}],
        "primary_keys":{"s.parents":["code"],"s.children":["code","line"]}}"#;

    const POLICY: &str = "version: 1\ntables:\n  s.parents:\n    code: { action: keep }\n    name: { action: fake, kind: company_name, domain: n }\n    amount: { action: keep }\n    kind: { action: categorical, domain: k, values: [a, b] }\n    made_at: { action: default }\n  s.children:\n    code: { action: keep }\n    line: { action: keep }\n    day: { action: keep }\n";

    #[test]
    fn keys_are_unique_and_references_resolve() {
        let catalog = Catalog::parse(CATALOG.as_bytes()).unwrap();
        let policy = Policy::parse(POLICY.as_bytes()).unwrap();
        let root = RootKey::ephemeral().unwrap();
        let order = vec!["s.parents".to_owned(), "s.children".to_owned()];
        let counts = BTreeMap::from([("s.children".to_owned(), 500)]);
        let plans = plan(&policy, &catalog, &order, &counts, 50, &root).unwrap();
        assert_eq!(plans[0].columns(), ["amount", "code", "kind", "name"]);
        let referenced = HashSet::from([("s.parents".to_owned(), "code".to_owned())]);
        let mut rng = Rng::from_seed(7);
        let mut keys = Keys::default();
        let mut parents = Vec::new();
        let made = rows(&plans[0], &mut rng, &mut keys, &referenced, |l| {
            parents.push(String::from_utf8(l.to_vec()).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(made, 50);
        let codes: HashSet<String> = parents
            .iter()
            .map(|l| l.split('\t').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(codes.len(), 50);
        assert!(codes.contains("COD-000001"));
        for l in &parents {
            let f: Vec<&str> = l.trim_end().split('\t').collect();
            assert!(f[0] == "\\N" || f[0].parse::<f64>().unwrap() <= 99_999.99);
            assert!(f[2] == "a" || f[2] == "b");
            assert!(!f[3].is_empty() && f[3].chars().count() <= 40);
        }
        let mut children = Vec::new();
        rows(&plans[1], &mut rng, &mut keys, &HashSet::new(), |l| {
            children.push(String::from_utf8(l.to_vec()).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(children.len(), 500);
        for l in &children {
            let f: Vec<&str> = l.trim_end().split('\t').collect();
            assert!(codes.contains(f[0]), "dangling reference {}", f[0]);
            assert!(f[1].starts_with("2024-") || f[1].starts_with("2025-"));
        }
    }

    #[test]
    fn missing_parents_and_limits_are_refused() {
        let catalog = Catalog::parse(CATALOG.as_bytes()).unwrap();
        let policy = Policy::parse(
            "version: 1\ntables:\n  s.children:\n    code: { action: keep }\n    line: { action: keep }\n    day: { action: keep }\n".as_bytes(),
        )
        .unwrap();
        let root = RootKey::ephemeral().unwrap();
        let order = vec!["s.children".to_owned()];
        assert!(plan(&policy, &catalog, &order, &BTreeMap::new(), 10, &root).is_err());
        assert_eq!(precision("numeric(14,2)"), Some((14, 2)));
        assert_eq!(enum_values("enum('a','b''c')"), ["a", "b'c"]);
        assert_eq!(civil(19_723), (2024, 1, 1));
    }
}

//! Re-identification risk analysis over the values staging will see.
//!
//! Two questions, answered per table:
//!
//! 1. **Linkage keys.** Is a column emitted unchanged (`keep`) while being
//!    (almost) unique per row? Then anyone who can read production can join
//!    a staging row back to the real person, whatever was masked around it.
//! 2. **k-anonymity.** Grouping rows by their quasi-identifiers (by default the
//!    `keep` columns without id-like names), how small is the smallest group,
//!    and how many records sit in groups smaller than `k`?
//!
//! Values are never stored: each one is reduced to a 128-bit keyed BLAKE3
//! digest under a per-run key. Memory is capped by `column_cap` and
//! `class_cap`; beyond the cap the report says the figures are lower bounds.

use cloak_crypto::{Purpose, RootKey};
use cloak_policy::{Policy, RiskSettings, Rule};
use serde::Serialize;
use std::collections::HashMap;
use zeroize::Zeroizing;

/// Distinct values tracked per column before counting stops.
pub const DEFAULT_COLUMN_CAP: usize = 250_000;
/// Distinct quasi-identifier combinations tracked per table.
pub const DEFAULT_CLASS_CAP: usize = 1_000_000;
/// A kept column is a linkage key when at least this share of its non-null
/// values is distinct.
const LINKAGE_RATIO: f64 = 0.95;
/// Below this many non-null values a ratio says little.
const LINKAGE_MIN_ROWS: u64 = 20;

type Digest = [u8; 16];

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RiskReport {
    pub k: u32,
    pub tables: Vec<TableRisk>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TableRisk {
    pub table: String,
    pub rows: u64,
    /// Quasi-identifiers used for grouping, and where they came from.
    pub quasi_identifiers: Vec<String>,
    pub quasi_identifier_source: &'static str,
    pub classes: Option<u64>,
    pub k_min: Option<u64>,
    pub records_below_k: Option<u64>,
    pub unique_records: Option<u64>,
    /// True when `class_cap` was reached: class figures are lower bounds.
    pub saturated: bool,
    pub columns: Vec<ColumnRisk>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ColumnRisk {
    pub column: String,
    pub rule: String,
    pub non_null: u64,
    pub distinct: u64,
    /// Values that occur exactly once.
    pub singletons: u64,
    pub saturated: bool,
    pub linkage_key: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub severity: &'static str,
    pub code: &'static str,
    pub table: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    /// English explanation. The structured fields below let other front
    /// ends (the Turkish web UI) phrase it themselves.
    pub message: String,
    /// Rows affected (below k), or non-null values (linkage key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// Rows in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Rows that are unique on their quasi-identifiers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique: Option<u64>,
    /// Share of distinct values, in percent (linkage key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distinct_pct: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub quasi_identifiers: Vec<String>,
}

/// Finding severity, ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Medium,
    High,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    fn parse(text: &str) -> Self {
        match text {
            "high" => Severity::High,
            "medium" => Severity::Medium,
            _ => Severity::Info,
        }
    }
}

impl RiskReport {
    /// True when any finding has severity `high`.
    pub fn has_high_findings(&self) -> bool {
        self.reaches(Severity::High)
    }

    /// True when any finding is at or above `level`.
    pub fn reaches(&self, level: Severity) -> bool {
        self.findings
            .iter()
            .any(|f| Severity::parse(f.severity) >= level)
    }
}

struct Counter {
    counts: HashMap<Digest, u32>,
    total: u64,
    cap: usize,
    saturated: bool,
}

impl Counter {
    fn new(cap: usize) -> Self {
        Self {
            counts: HashMap::new(),
            total: 0,
            cap,
            saturated: false,
        }
    }

    fn add(&mut self, digest: Digest) {
        self.total += 1;
        if let Some(count) = self.counts.get_mut(&digest) {
            *count = count.saturating_add(1);
        } else if self.counts.len() < self.cap {
            self.counts.insert(digest, 1);
        } else {
            self.saturated = true;
        }
    }

    fn singletons(&self) -> u64 {
        self.counts.values().filter(|c| **c == 1).count() as u64
    }
}

struct ColumnState {
    name: String,
    rule: String,
    /// Position of the field in each row.
    index: usize,
    counter: Counter,
}

struct TableState {
    table: String,
    rows: u64,
    /// Kept columns, analysed one by one.
    columns: Vec<ColumnState>,
    /// Field positions forming the quasi-identifier, with names.
    qi: Vec<(usize, String)>,
    qi_source: &'static str,
    classes: Counter,
}

/// Streaming analyser. Feed it headers and rows; call [`RiskAnalyzer::finish`].
pub struct RiskAnalyzer {
    key: Zeroizing<[u8; 32]>,
    settings: RiskSettings,
    column_cap: usize,
    class_cap: usize,
    tables: Vec<TableState>,
}

fn id_like(column: &str) -> bool {
    column == "id"
        || column == "uuid"
        || ["_id", "_uuid", "_key", "_no", "_number", "_ref", "_code"]
            .iter()
            .any(|suffix| column.ends_with(suffix))
}

pub fn selects_quasi_identifier(explicit: Option<&[String]>, name: &str, rule: &Rule) -> bool {
    match explicit {
        Some(list) => list.iter().any(|column| column == name),
        None => *rule == Rule::Keep && !id_like(name),
    }
}

impl RiskAnalyzer {
    pub fn new(root: &RootKey, policy: &Policy) -> Self {
        Self::with_caps(root, policy, DEFAULT_COLUMN_CAP, DEFAULT_CLASS_CAP)
    }

    pub fn with_caps(root: &RootKey, policy: &Policy, column_cap: usize, class_cap: usize) -> Self {
        Self {
            key: root.derive(Purpose::Risk, "risk"),
            settings: policy.risk().cloned().unwrap_or_default(),
            column_cap,
            class_cap,
            tables: Vec::new(),
        }
    }

    /// Starts a table whose output columns are those of `transformer`.
    pub fn begin_table(&mut self, table: &str, transformer: &crate::TableTransformer) {
        let columns = transformer.risk_columns();
        self.begin_columns(table, &columns);
    }

    pub(crate) fn begin_columns(&mut self, table: &str, columns: &[(&String, &Rule)]) {
        let explicit = self.settings.quasi_identifiers.get(table);
        let qi: Vec<(usize, String)> = columns
            .iter()
            .enumerate()
            .filter(|(_, (name, rule))| {
                selects_quasi_identifier(explicit.map(Vec::as_slice), name, rule)
            })
            .map(|(index, (name, _))| (index, (*name).clone()))
            .collect();
        let kept = columns
            .iter()
            .enumerate()
            .filter(|(_, (_, rule))| **rule == Rule::Keep)
            .map(|(index, (name, rule))| ColumnState {
                name: (*name).clone(),
                rule: rule.label(),
                index,
                counter: Counter::new(self.column_cap),
            })
            .collect();
        self.tables.push(TableState {
            table: table.to_owned(),
            rows: 0,
            columns: kept,
            qi,
            qi_source: if explicit.is_some() {
                "policy"
            } else {
                "default: keep columns without id-like names"
            },
            classes: Counter::new(self.class_cap),
        });
    }

    fn digest(key: &[u8; 32], parts: &[&[u8]]) -> Digest {
        let mut hasher = blake3::Hasher::new_keyed(key);
        for part in parts {
            // Length-prefix each part so ("ab","c") and ("a","bc") differ.
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
        out
    }

    /// `fields` are the output fields of one row, COPY-escaped.
    pub fn row(&mut self, fields: &[&[u8]]) {
        let key = &self.key;
        let Some(table) = self.tables.last_mut() else {
            return;
        };
        table.rows += 1;
        for column in &mut table.columns {
            let value = fields[column.index];
            if value != b"\\N" {
                column.counter.add(Self::digest(key, &[value]));
            }
        }
        if !table.qi.is_empty() {
            let parts: Vec<&[u8]> = table.qi.iter().map(|(i, _)| fields[*i]).collect();
            table.classes.add(Self::digest(key, &parts));
        }
    }

    /// Builds the report for everything seen so far.
    pub fn report(&self) -> RiskReport {
        let k = self.settings.k;
        let mut findings = Vec::new();
        let mut tables = Vec::new();
        for state in &self.tables {
            let mut columns = Vec::new();
            for c in &state.columns {
                let distinct = c.counter.counts.len() as u64;
                let linkage_key = c.counter.total >= LINKAGE_MIN_ROWS
                    && distinct as f64 >= LINKAGE_RATIO * c.counter.total as f64;
                if linkage_key {
                    findings.push(Finding {
                        severity: "high",
                        code: "linkage_key",
                        table: state.table.clone(),
                        column: Some(c.name.clone()),
                        message: format!(
                            "{}.{} is kept and {:.0}% distinct: anyone with production access can join staging rows back to real records. Mask it (token or fpe) or accept the risk explicitly.",
                            state.table,
                            c.name,
                            100.0 * distinct as f64 / c.counter.total as f64
                        ),
                        rows: Some(c.counter.total),
                        total: Some(state.rows),
                        unique: None,
                        distinct_pct: Some((100 * distinct / c.counter.total.max(1)) as u32),
                        quasi_identifiers: Vec::new(),
                    });
                }
                columns.push(ColumnRisk {
                    column: c.name.clone(),
                    rule: c.rule.clone(),
                    non_null: c.counter.total,
                    distinct,
                    singletons: c.counter.singletons(),
                    saturated: c.counter.saturated,
                    linkage_key,
                });
            }

            let (mut classes, mut k_min, mut below, mut unique) = (None, None, None, None);
            if !state.qi.is_empty() && state.rows > 0 {
                let counts = &state.classes.counts;
                classes = Some(counts.len() as u64);
                k_min = counts.values().min().map(|m| u64::from(*m));
                let small: u64 = counts
                    .values()
                    .filter(|c| **c < k)
                    .map(|c| u64::from(*c))
                    .sum();
                below = Some(small);
                unique = Some(state.classes.singletons());
                if small > 0 {
                    let share = 100.0 * small as f64 / state.rows as f64;
                    findings.push(Finding {
                        severity: if share >= 5.0 { "high" } else { "medium" },
                        code: "below_k",
                        table: state.table.clone(),
                        column: None,
                        message: format!(
                            "{small} of {} rows ({share:.1}%) sit in groups of fewer than {k} rows with the same quasi-identifiers ({}); {} are unique. Generalise or mask one of these columns.",
                            state.rows,
                            state.qi.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>().join(", "),
                            unique.unwrap_or(0)
                        ),
                        rows: Some(small),
                        total: Some(state.rows),
                        unique,
                        distinct_pct: None,
                        quasi_identifiers: state.qi.iter().map(|(_, n)| n.clone()).collect(),
                    });
                }
            }
            if state.classes.saturated || state.columns.iter().any(|c| c.counter.saturated) {
                findings.push(Finding {
                    severity: "info",
                    code: "saturated",
                    table: state.table.clone(),
                    column: None,
                    message: "Distinct-value cap reached; counts are lower bounds.".into(),
                    rows: None,
                    total: Some(state.rows),
                    unique: None,
                    distinct_pct: None,
                    quasi_identifiers: Vec::new(),
                });
            }
            tables.push(TableRisk {
                table: state.table.clone(),
                rows: state.rows,
                quasi_identifiers: state.qi.iter().map(|(_, n)| n.clone()).collect(),
                quasi_identifier_source: state.qi_source,
                classes,
                k_min,
                records_below_k: below,
                unique_records: unique,
                saturated: state.classes.saturated,
                columns,
            });
        }
        RiskReport {
            k,
            tables,
            findings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_like_names() {
        for name in ["id", "account_id", "tax_no", "order_number", "ref_code"] {
            assert!(id_like(name), "{name}");
        }
        for name in ["city", "birth_year", "segment", "identity"] {
            assert!(!id_like(name), "{name}");
        }
    }

    #[test]
    fn digest_parts_are_unambiguous() {
        let key = [1u8; 32];
        assert_ne!(
            RiskAnalyzer::digest(&key, &[b"ab", b"c"]),
            RiskAnalyzer::digest(&key, &[b"a", b"bc"])
        );
    }
}

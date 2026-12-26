use crate::{OnInvalid, Policy, REDACTION, Rule, identifier, qualified};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("catalog exceeds the size limit")]
    TooLarge,
    #[error("invalid catalog format")]
    Syntax,
    #[error("invalid catalog version, name or foreign-key reference")]
    Invalid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    version: u32,
    pub(crate) tables: BTreeMap<String, BTreeMap<String, Column>>,
    pub(crate) foreign_keys: Vec<ForeignKey>,
    /// Primary-key columns per table. Absent in catalogs exported before 0.6.
    #[serde(default)]
    pub(crate) primary_keys: BTreeMap<String, Vec<String>>,
}

/// Read-only view of one column's metadata.
#[derive(Debug, Clone, Copy)]
pub struct ColumnInfo<'a> {
    pub nullable: bool,
    pub generated: bool,
    pub has_default: bool,
    pub text_capacity: Option<u32>,
    pub data_type: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Column {
    pub(crate) nullable: bool,
    pub(crate) generated: bool,
    pub(crate) text_capacity: Option<u32>,
    /// PostgreSQL `format_type` output, e.g. `numeric(18,2)`. Optional for
    /// catalogs exported by older versions; type checks are skipped then.
    #[serde(default)]
    pub(crate) data_type: Option<String>,
    #[serde(default)]
    pub(crate) has_default: bool,
}

impl Column {
    /// The type name without length, precision or modifiers, lowercased:
    /// `numeric(18,2)` → `numeric`, `int unsigned` → `int`,
    /// `double precision` → `double`.
    fn base_type(&self) -> Option<String> {
        self.data_type.as_deref().map(|t| {
            t.trim()
                .to_ascii_lowercase()
                .split(['(', ' '])
                .next()
                .unwrap_or("")
                .to_owned()
        })
    }

    /// PostgreSQL and MySQL/MariaDB numeric types.
    fn numeric(&self) -> Option<bool> {
        self.base_type().map(|t| {
            matches!(
                t.as_str(),
                "smallint"
                    | "integer"
                    | "bigint"
                    | "numeric"
                    | "real"
                    | "double"
                    | "money"
                    | "tinyint"
                    | "mediumint"
                    | "int"
                    | "decimal"
                    | "float"
                    | "smallmoney"
            )
        })
    }

    /// Date and timestamp types (not `time`, which has no date to shift).
    fn temporal(&self) -> Option<bool> {
        self.base_type().map(|t| {
            matches!(
                t.as_str(),
                "date"
                    | "timestamp"
                    | "datetime"
                    | "datetime2"
                    | "smalldatetime"
                    | "datetimeoffset"
            )
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ForeignKey {
    pub(crate) table: String,
    pub(crate) column: String,
    pub(crate) references_table: String,
    pub(crate) references_column: String,
}

#[derive(Serialize)]
pub struct Report {
    version: u32,
    tables: usize,
    columns: usize,
    issues: Vec<Issue>,
}

#[derive(Serialize)]
struct Issue {
    table: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    column: Option<String>,
    code: &'static str,
}

impl Report {
    pub fn issue_codes(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.issues.iter().map(|issue| issue.code)
    }

    pub fn is_ready(&self) -> bool {
        self.issues.is_empty()
    }

    pub fn to_yaml(&self) -> Result<String, serde_yaml_ng::Error> {
        yaml_serde::to_string(self).map_err(serde::ser::Error::custom)
    }

    pub(crate) fn new(catalog: &Catalog) -> Self {
        Report {
            version: 1,
            tables: catalog.tables.len(),
            columns: catalog.tables.values().map(BTreeMap::len).sum(),
            issues: Vec::new(),
        }
    }

    /// (table, column, code) per issue.
    pub fn issues(&self) -> impl Iterator<Item = (&str, Option<&str>, &'static str)> + '_ {
        self.issues
            .iter()
            .map(|i| (i.table.as_str(), i.column.as_deref(), i.code))
    }

    pub(crate) fn issue(&mut self, table: &str, column: Option<&str>, code: &'static str) {
        self.issues.push(Issue {
            table: table.into(),
            column: column.map(str::to_owned),
            code,
        });
    }
}

impl Catalog {
    pub const MAX_BYTES: usize = MAX_BYTES;

    pub fn column(&self, table: &str, column: &str) -> Option<ColumnInfo<'_>> {
        let c = self.tables.get(table)?.get(column)?;
        Some(ColumnInfo {
            nullable: c.nullable,
            generated: c.generated,
            has_default: c.has_default,
            text_capacity: c.text_capacity,
            data_type: c.data_type.as_deref(),
        })
    }

    /// Primary-key columns of `table`; empty when unknown or absent.
    pub fn primary_key(&self, table: &str) -> &[String] {
        self.primary_keys.get(table).map_or(&[], Vec::as_slice)
    }

    /// The column's type as the catalog reports it, e.g. `numeric(18,2)`.
    pub fn data_type(&self, table: &str, column: &str) -> Option<&str> {
        self.tables.get(table)?.get(column)?.data_type.as_deref()
    }

    /// (child table, child column, parent table, parent column) per foreign-key column.
    pub fn foreign_key_columns(&self) -> impl Iterator<Item = (&str, &str, &str, &str)> + '_ {
        self.foreign_keys.iter().map(|k| {
            (
                k.table.as_str(),
                k.column.as_str(),
                k.references_table.as_str(),
                k.references_column.as_str(),
            )
        })
    }

    pub fn nullable(&self, table: &str, column: &str) -> bool {
        self.tables
            .get(table)
            .and_then(|t| t.get(column))
            .is_some_and(|c| c.nullable)
    }

    /// (child table, parent table) for every foreign key.
    pub fn dependencies(&self) -> impl Iterator<Item = (&String, &String)> + '_ {
        self.foreign_keys
            .iter()
            .map(|k| (&k.table, &k.references_table))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, CatalogError> {
        if bytes.len() > MAX_BYTES {
            return Err(CatalogError::TooLarge);
        }
        let value =
            yaml_serde::from_slice::<yaml_serde::Value>(bytes).map_err(|_| CatalogError::Syntax)?;
        let catalog = yaml_serde::from_value::<Self>(value).map_err(|_| CatalogError::Syntax)?;
        if catalog.version != 1 || catalog.tables.is_empty() {
            return Err(CatalogError::Invalid);
        }
        for (table, columns) in &catalog.tables {
            if !qualified(table)
                || columns.is_empty()
                || columns.keys().any(|column| !identifier(column, 63))
            {
                return Err(CatalogError::Invalid);
            }
        }
        for key in &catalog.foreign_keys {
            if !catalog
                .tables
                .get(&key.table)
                .is_some_and(|columns| columns.contains_key(&key.column))
                || !qualified(&key.references_table)
                || !identifier(&key.references_column, 63)
                || catalog
                    .tables
                    .get(&key.references_table)
                    .is_some_and(|columns| !columns.contains_key(&key.references_column))
            {
                return Err(CatalogError::Invalid);
            }
        }
        Ok(catalog)
    }

    pub fn plan(&self, policy: &Policy) -> Report {
        let mut report = Report::new(self);

        for (table, columns) in &self.tables {
            let Some(rules) = policy.tables().get(table) else {
                report.issue(table, None, "uncovered_table");
                continue;
            };
            for (column, metadata) in columns {
                let code = match rules.get(column) {
                    None => Some("uncovered_column"),
                    Some(rule) if metadata.generated && *rule != Rule::Default => {
                        Some("generated_column_requires_default")
                    }
                    Some(rule) => rule_issue(rule, metadata),
                };
                if let Some(code) = code {
                    report.issue(table, Some(column), code);
                }
            }
            for column in rules.keys().filter(|column| !columns.contains_key(*column)) {
                report.issue(table, Some(column), "stale_column");
            }
        }

        for table in policy
            .tables()
            .keys()
            .filter(|table| !self.tables.contains_key(*table))
        {
            report.issue(table, None, "stale_table");
        }

        for key in &self.foreign_keys {
            let rule = |table: &str, column: &str| policy.tables().get(table)?.get(column);
            let left = rule(&key.table, &key.column);
            let right = rule(&key.references_table, &key.references_column);
            match (left, right) {
                (Some(left), Some(right)) if left == right && left.preserves_equality() => {}
                _ => report.issue(&key.table, Some(&key.column), "foreign_key_rule_mismatch"),
            }
        }
        report
    }
}

/// Compatibility of one rule with one column's metadata.
pub(crate) fn rule_issue(rule: &Rule, column: &Column) -> Option<&'static str> {
    let capacity = column.text_capacity;
    let fits = |len: usize| capacity.is_some_and(|c| c as usize >= len);
    let on_invalid_issue = |on_invalid: &OnInvalid| match on_invalid {
        OnInvalid::SetNull if !column.nullable => Some("null_on_required_column"),
        OnInvalid::Redact if !fits(REDACTION.len()) => Some("redact_requires_text_capacity_10"),
        _ => None,
    };
    match rule {
        Rule::Keep => None,
        Rule::SetNull if !column.nullable => Some("null_on_required_column"),
        Rule::SetNull => None,
        Rule::Default if !column.has_default && !column.nullable => {
            Some("default_requires_column_default")
        }
        Rule::Default => None,
        Rule::Token { .. } if !fits(64) => Some("token_requires_text_capacity_64"),
        Rule::Redact if !fits(REDACTION.len()) => Some("redact_requires_text_capacity_10"),
        Rule::Constant { value } if capacity.is_some() && !fits(value.chars().count()) => {
            Some("constant_exceeds_text_capacity")
        }
        Rule::Token { .. } | Rule::Redact | Rule::Constant { .. } => None,
        Rule::Noise { on_invalid, .. } | Rule::Round { on_invalid, .. } => {
            if column.numeric() == Some(false) && capacity.is_none() {
                Some("numeric_rule_on_non_numeric_column")
            } else {
                on_invalid_issue(on_invalid)
            }
        }
        Rule::DateShift { on_invalid, .. } => {
            if column.temporal() == Some(false) && capacity.is_none() {
                Some("date_rule_on_non_date_column")
            } else {
                on_invalid_issue(on_invalid)
            }
        }
        Rule::Digits { on_invalid, .. } => {
            if capacity.is_none() {
                Some("digits_requires_text_column")
            } else {
                on_invalid_issue(on_invalid)
            }
        }
        Rule::Scramble { .. } if capacity.is_none() => Some("scramble_requires_text_column"),
        Rule::Scramble { .. } => None,
        Rule::Fake { kind, .. } => {
            if capacity.is_none() {
                Some("fake_requires_text_column")
            } else if !fits(kind.to_faker().max_len()) {
                Some("fake_may_exceed_text_capacity")
            } else {
                None
            }
        }
        Rule::Categorical { values, .. } => {
            let longest = values.iter().map(|v| v.chars().count()).max().unwrap_or(0);
            if capacity.is_some() && !fits(longest) {
                Some("categorical_value_exceeds_text_capacity")
            } else {
                None
            }
        }
        // Output length is the plugin's business; the database checks it.
        Rule::Plugin { .. } => None,
    }
}

#[cfg(test)]
mod report_compatibility {
    use super::Report;

    #[test]
    fn yaml_keeps_the_public_error_type_and_format() {
        let report = Report {
            version: 1,
            tables: 1,
            columns: 2,
            issues: Vec::new(),
        };
        let result: Result<String, serde_yaml_ng::Error> = report.to_yaml();
        assert_eq!(
            result.unwrap(),
            "version: 1\ntables: 1\ncolumns: 2\nissues: []\n"
        );
    }
}

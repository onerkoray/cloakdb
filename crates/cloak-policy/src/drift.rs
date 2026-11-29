//! Schema drift: how a schema changed since it was last seen, and whether a
//! destination schema can take what a policy writes.

use crate::catalog::{Catalog, Column, Report};
use crate::{Policy, Rule};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One difference between two catalogs of the same schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub kind: ChangeKind,
    pub table: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    TableAdded,
    TableRemoved,
    ColumnAdded,
    ColumnRemoved,
    TypeChanged,
    NullabilityChanged,
    GeneratedChanged,
    DefaultChanged,
    ForeignKeyAdded,
    ForeignKeyRemoved,
}

impl ChangeKind {
    /// Whether a run with an unchanged policy could still be wrong after
    /// this change. Additions and removals are caught by the policy check;
    /// these are the ones it may let through.
    pub fn needs_review(self) -> bool {
        matches!(
            self,
            ChangeKind::TypeChanged
                | ChangeKind::NullabilityChanged
                | ChangeKind::GeneratedChanged
                | ChangeKind::ForeignKeyAdded
                | ChangeKind::ForeignKeyRemoved
        )
    }
}

fn type_name(column: &Column) -> String {
    let base = column.data_type.clone().unwrap_or_else(|| "?".into());
    match (column.data_type.is_some(), column.text_capacity) {
        (false, Some(capacity)) => format!("text({capacity})"),
        _ => base,
    }
}

fn nullability(column: &Column) -> String {
    if column.nullable { "null" } else { "not null" }.into()
}

impl Catalog {
    /// Changes from `self` (the earlier catalog) to `newer`, ordered by table
    /// and column.
    pub fn diff(&self, newer: &Catalog) -> Vec<Change> {
        let mut changes = Vec::new();
        let change = |kind, table: &str, column: Option<&str>, before, after| Change {
            kind,
            table: table.into(),
            column: column.map(str::to_owned),
            before,
            after,
        };
        let tables: BTreeSet<&String> = self.tables.keys().chain(newer.tables.keys()).collect();
        for table in tables {
            let (old, new) = match (self.tables.get(table), newer.tables.get(table)) {
                (Some(old), Some(new)) => (old, new),
                (None, Some(_)) => {
                    changes.push(change(ChangeKind::TableAdded, table, None, None, None));
                    continue;
                }
                (Some(_), None) => {
                    changes.push(change(ChangeKind::TableRemoved, table, None, None, None));
                    continue;
                }
                (None, None) => continue,
            };
            let columns: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
            for column in columns {
                let c = Some(column.as_str());
                match (old.get(column), new.get(column)) {
                    (None, Some(n)) => changes.push(change(
                        ChangeKind::ColumnAdded,
                        table,
                        c,
                        None,
                        Some(type_name(n)),
                    )),
                    (Some(o), None) => changes.push(change(
                        ChangeKind::ColumnRemoved,
                        table,
                        c,
                        Some(type_name(o)),
                        None,
                    )),
                    (Some(o), Some(n)) => {
                        let (a, b) = (type_name(o), type_name(n));
                        if a != b {
                            changes.push(change(
                                ChangeKind::TypeChanged,
                                table,
                                c,
                                Some(a),
                                Some(b),
                            ));
                        }
                        if o.nullable != n.nullable {
                            changes.push(change(
                                ChangeKind::NullabilityChanged,
                                table,
                                c,
                                Some(nullability(o)),
                                Some(nullability(n)),
                            ));
                        }
                        if o.generated != n.generated {
                            changes.push(change(
                                ChangeKind::GeneratedChanged,
                                table,
                                c,
                                None,
                                None,
                            ));
                        }
                        if o.has_default != n.has_default {
                            changes.push(change(ChangeKind::DefaultChanged, table, c, None, None));
                        }
                    }
                    (None, None) => {}
                }
            }
        }
        let keys = |catalog: &Catalog| -> BTreeMap<(String, String), String> {
            catalog
                .foreign_keys
                .iter()
                .map(|k| {
                    (
                        (k.table.clone(), k.column.clone()),
                        format!("{}.{}", k.references_table, k.references_column),
                    )
                })
                .collect()
        };
        let (old_keys, new_keys) = (keys(self), keys(newer));
        for ((table, column), target) in &new_keys {
            if old_keys.get(&(table.clone(), column.clone())) != Some(target) {
                changes.push(change(
                    ChangeKind::ForeignKeyAdded,
                    table,
                    Some(column),
                    None,
                    Some(target.clone()),
                ));
            }
        }
        for ((table, column), target) in &old_keys {
            if new_keys.get(&(table.clone(), column.clone())) != Some(target) {
                changes.push(change(
                    ChangeKind::ForeignKeyRemoved,
                    table,
                    Some(column),
                    Some(target.clone()),
                    None,
                ));
            }
        }
        changes.sort_by(|a, b| (&a.table, &a.column).cmp(&(&b.table, &b.column)));
        changes
    }

    /// Whether `destination` can take the columns `policy` writes from this
    /// (source) catalog. Checked before anything is written, so a mismatch
    /// fails the run up front rather than half-way through a COPY.
    pub fn check_destination(&self, destination: &Catalog, policy: &Policy) -> Report {
        let mut report = Report::new(destination);
        for (table, rules) in policy.tables() {
            let Some(source) = self.tables.get(table) else {
                continue;
            };
            let Some(target) = destination.tables.get(table) else {
                report.issue(table, None, "destination_table_missing");
                continue;
            };
            let written: BTreeSet<&String> = rules
                .iter()
                .filter(|(_, rule)| **rule != Rule::Default)
                .map(|(column, _)| column)
                .collect();
            for column in &written {
                let Some(to) = target.get(*column) else {
                    report.issue(table, Some(column), "destination_column_missing");
                    continue;
                };
                if to.generated {
                    report.issue(table, Some(column), "destination_column_generated");
                    continue;
                }
                let Some(from) = source.get(*column) else {
                    continue;
                };
                if let (Some(a), Some(b)) = (&from.data_type, &to.data_type)
                    && a != b
                {
                    report.issue(table, Some(column), "destination_type_mismatch");
                    continue;
                }
                if let (Some(a), Some(b)) = (from.text_capacity, to.text_capacity)
                    && b < a
                {
                    report.issue(table, Some(column), "destination_capacity_smaller");
                }
            }
            for (column, to) in target {
                if !written.contains(column) && !to.nullable && !to.has_default && !to.generated {
                    report.issue(
                        table,
                        Some(column),
                        "destination_required_column_not_loaded",
                    );
                }
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog(json: &str) -> Catalog {
        Catalog::parse(json.as_bytes()).unwrap()
    }

    const BASE: &str = r#"{"version":1,"tables":{
        "public.suppliers":{"id":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"integer"},
                            "code":{"nullable":false,"generated":false,"text_capacity":12,"data_type":"character varying(12)"}},
        "public.orders":{"id":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"integer"},
                         "supplier_id":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"integer"},
                         "total":{"nullable":true,"generated":false,"text_capacity":null,"data_type":"numeric(18,2)"}}},
        "foreign_keys":[{"table":"public.orders","column":"supplier_id","references_table":"public.suppliers","references_column":"id"}]}"#;

    #[test]
    fn identical_catalogs_have_no_changes() {
        assert!(catalog(BASE).diff(&catalog(BASE)).is_empty());
    }

    #[test]
    fn reports_each_kind_of_change() {
        let newer = catalog(
            r#"{"version":1,"tables":{
            "public.suppliers":{"id":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"bigint"},
                                "code":{"nullable":true,"generated":false,"text_capacity":12,"data_type":"character varying(12)"},
                                "segment":{"nullable":true,"generated":false,"text_capacity":20,"data_type":"character varying(20)"}},
            "public.contracts":{"id":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"integer"}}},
            "foreign_keys":[]}"#,
        );
        let kinds: Vec<(ChangeKind, &str, Option<&str>)> = catalog(BASE)
            .diff(&newer)
            .iter()
            .map(|c| {
                (
                    c.kind,
                    &*c.table.clone().leak(),
                    c.column.clone().map(|s| &*s.leak()),
                )
            })
            .collect();
        assert!(kinds.contains(&(ChangeKind::TableAdded, "public.contracts", None)));
        assert!(kinds.contains(&(ChangeKind::TableRemoved, "public.orders", None)));
        assert!(kinds.contains(&(ChangeKind::TypeChanged, "public.suppliers", Some("id"))));
        assert!(kinds.contains(&(
            ChangeKind::NullabilityChanged,
            "public.suppliers",
            Some("code")
        )));
        assert!(kinds.contains(&(ChangeKind::ColumnAdded, "public.suppliers", Some("segment"))));
        assert!(kinds.contains(&(
            ChangeKind::ForeignKeyRemoved,
            "public.orders",
            Some("supplier_id")
        )));
        assert!(ChangeKind::TypeChanged.needs_review() && !ChangeKind::ColumnAdded.needs_review());
    }

    #[test]
    fn destination_checks_catch_what_copy_would_fail_on() {
        let policy = Policy::parse(
            br#"version: 1
tables:
  public.suppliers:
    id: { action: keep }
    code: { action: scramble, domain: supplier }
  public.orders:
    id: { action: keep }
    supplier_id: { action: keep }
    total: { action: default }
"#,
        )
        .unwrap();
        let source = catalog(BASE);
        assert!(source.check_destination(&source, &policy).is_ready());

        let destination = catalog(
            r#"{"version":1,"tables":{
            "public.suppliers":{"id":{"nullable":false,"generated":false,"text_capacity":null,"data_type":"bigint"},
                                "code":{"nullable":false,"generated":false,"text_capacity":8,"data_type":"character varying(8)"},
                                "region":{"nullable":false,"generated":false,"text_capacity":10,"data_type":"character varying(10)"}}},
            "foreign_keys":[]}"#,
        );
        let codes: Vec<&str> = source
            .check_destination(&destination, &policy)
            .issue_codes()
            .collect();
        assert_eq!(
            codes,
            [
                "destination_table_missing",
                "destination_type_mismatch",
                "destination_type_mismatch",
                "destination_required_column_not_loaded"
            ]
        );
    }
}

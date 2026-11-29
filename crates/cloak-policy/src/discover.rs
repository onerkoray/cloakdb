//! Draft policy generation from catalog metadata (column names, types and
//! foreign keys). No application rows are read: discovery is metadata-only by
//! design, so running it never moves personal data.

use crate::catalog::{Column, rule_issue};
use crate::{Catalog, FakeKind, OnInvalid, Rule};
use std::collections::BTreeMap;
use std::fmt::Write;

struct Draft {
    rule: Rule,
    note: Option<String>,
}

fn words(column: &str) -> Vec<&str> {
    column.split('_').filter(|w| !w.is_empty()).collect()
}

fn noise(domain: &str, meta: &Column) -> Rule {
    Rule::Noise {
        domain: domain.into(),
        min_pct: -10,
        max_pct: 10,
        decimals: None,
        key: None,
        on_invalid: if meta.nullable {
            OnInvalid::SetNull
        } else {
            OnInvalid::Reject
        },
    }
}

fn erase(meta: &Column) -> Rule {
    if meta.text_capacity.is_some_and(|c| c >= 10) {
        Rule::Redact
    } else {
        Rule::SetNull
    }
}

/// Classifies one column by name and type. Returns the rule and the reason.
fn classify(column: &str, meta: &Column) -> Option<(Rule, &'static str)> {
    let w = words(column);
    let has = |list: &[&str]| w.iter().any(|word| list.contains(word));
    let joined = w.concat();
    let text = meta.text_capacity.is_some();
    let numeric = meta.data_type.as_deref().map(|t| {
        [
            "smallint", "integer", "bigint", "numeric", "real", "double", "money",
        ]
        .iter()
        .any(|p| t.starts_with(p))
    });
    let date = meta
        .data_type
        .as_deref()
        .map(|t| t.starts_with("date") || t.starts_with("timestamp"));

    if has(&[
        "password", "sifre", "parola", "secret", "token", "salt", "hash",
    ]) || joined.contains("apikey")
    {
        return Some((erase(meta), "credential or secret"));
    }
    // Personal data may exist in any database. CloakDB ships no formats for
    // it on purpose: such columns are erased and flagged for review.
    if has(&[
        "email", "eposta", "mail", "phone", "telefon", "gsm", "tel", "iban", "tckn", "tc",
    ]) || joined.contains("kimlik")
        || (text && has(&["address", "adres"]))
    {
        return Some((erase(meta), "possible personal data: erased, review"));
    }
    if text
        && (has(&[
            "company",
            "firma",
            "unvan",
            "supplier",
            "vendor",
            "tedarikci",
            "bayi",
            "dealer",
        ]) && has(&["name", "ad", "adi", "unvan", "title"])
            || joined == "unvan"
            || joined == "firmaadi")
    {
        return Some((
            Rule::Fake {
                kind: FakeKind::CompanyName,
                domain: "company_name".into(),
            },
            "company name",
        ));
    }
    if numeric != Some(false)
        && has(&[
            "price", "fiyat", "cost", "maliyet", "amount", "tutar", "total", "toplam", "bedel",
            "ucret", "salary", "maas", "revenue", "ciro", "margin", "marj", "discount", "iskonto",
            "budget", "butce", "value", "deger",
        ])
        && (numeric == Some(true) || !text)
    {
        return Some((
            noise(
                &format!("{}_amount", w.first().copied().unwrap_or("value")),
                meta,
            ),
            "monetary amount",
        ));
    }
    if date == Some(true) && w.last() != Some(&"at") {
        return Some((
            Rule::DateShift {
                domain: "dates".into(),
                max_days: 15,
                key: None,
                on_invalid: OnInvalid::Reject,
            },
            "business date: consider a key column so intervals stay intact",
        ));
    }
    if text
        && has(&[
            "note",
            "notes",
            "not",
            "comment",
            "comments",
            "aciklama",
            "description",
            "remark",
            "memo",
            "terms",
            "sartlar",
            "kosullar",
        ])
    {
        return Some((
            Rule::Fake {
                kind: FakeKind::Text,
                domain: "free_text".into(),
            },
            "free text",
        ));
    }
    if text
        && (has(&[
            "code", "kod", "kodu", "no", "number", "numara", "ref", "sku",
        ]) || joined.ends_with("no"))
    {
        return Some((
            Rule::Scramble {
                domain: format!("{}_code", w.first().copied().unwrap_or("code")),
                only: Some(crate::CharClass::Digits),
            },
            "business code",
        ));
    }
    None
}

pub(crate) fn draft(
    catalog: &Catalog,
) -> BTreeMap<String, BTreeMap<String, (Rule, Option<String>)>> {
    let mut tables: BTreeMap<String, BTreeMap<String, Draft>> = BTreeMap::new();
    for (table, columns) in &catalog.tables {
        let entry = tables.entry(table.clone()).or_default();
        for (column, meta) in columns {
            let draft = if meta.generated {
                Draft {
                    rule: Rule::Default,
                    note: Some("generated or identity column: the target computes it".into()),
                }
            } else {
                match classify(column, meta) {
                    Some((rule, reason)) => Draft {
                        rule,
                        note: Some(format!("detected: {reason}")),
                    },
                    None => Draft {
                        rule: Rule::Keep,
                        note: (meta.text_capacity.is_some() && !meta.generated)
                            .then(|| "REVIEW: free-form text kept as-is".to_owned()),
                    },
                }
            };
            entry.insert(column.clone(), draft);
        }
    }

    // Foreign keys must carry the referenced column's rule, or joins break.
    for _ in 0..8 {
        let mut changed = false;
        for key in &catalog.foreign_keys {
            let Some(parent) = tables
                .get(&key.references_table)
                .and_then(|t| t.get(&key.references_column))
                .map(|d| d.rule.clone())
            else {
                continue;
            };
            if let Some(child) = tables
                .get_mut(&key.table)
                .and_then(|t| t.get_mut(&key.column))
                && child.rule != parent
            {
                child.rule = parent;
                child.note = Some(format!(
                    "follows foreign key to {}.{}",
                    key.references_table, key.references_column
                ));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Fall back conservatively where a rule cannot fit the column.
    for (table, columns) in &catalog.tables {
        for (column, meta) in columns {
            let draft = tables
                .get_mut(table)
                .and_then(|t| t.get_mut(column))
                .expect("drafted above");
            if let Some(code) = rule_issue(&draft.rule, meta) {
                draft.note = Some(format!(
                    "REVIEW: {code}; fell back from {}",
                    draft.rule.label()
                ));
                draft.rule = if meta.nullable {
                    Rule::SetNull
                } else {
                    Rule::Keep
                };
            }
        }
    }

    tables
        .into_iter()
        .map(|(table, columns)| {
            let columns = columns
                .into_iter()
                .map(|(column, d)| (column, (d.rule, d.note)))
                .collect();
            (table, columns)
        })
        .collect()
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn on_invalid(out: &mut String, value: &OnInvalid) {
    match value {
        OnInvalid::Reject => {}
        OnInvalid::SetNull => out.push_str(", on_invalid: set_null"),
        OnInvalid::Redact => out.push_str(", on_invalid: redact"),
    }
}

pub(crate) fn render_rule(rule: &Rule) -> String {
    let mut out = format!(
        "{{ action: {}",
        match rule {
            Rule::Fake { .. } => "fake".to_owned(),
            other => other.label(),
        }
    );
    match rule {
        Rule::Keep | Rule::SetNull | Rule::Default | Rule::Redact => {}
        Rule::Constant { value } => {
            let _ = write!(out, ", value: {}", quote(value));
        }
        Rule::Scramble { domain, only } => {
            let _ = write!(out, ", domain: {domain}");
            match only {
                Some(crate::CharClass::Digits) => out.push_str(", only: digits"),
                Some(crate::CharClass::Letters) => out.push_str(", only: letters"),
                None => {}
            }
        }
        Rule::Token { domain } => {
            let _ = write!(out, ", domain: {domain}");
        }
        Rule::Noise {
            domain,
            min_pct,
            max_pct,
            decimals,
            key,
            on_invalid: oi,
        } => {
            let _ = write!(
                out,
                ", domain: {domain}, min_pct: {min_pct}, max_pct: {max_pct}"
            );
            if let Some(d) = decimals {
                let _ = write!(out, ", decimals: {d}");
            }
            if let Some(k) = key {
                let _ = write!(out, ", key: {k}");
            }
            on_invalid(&mut out, oi);
        }
        Rule::Round {
            step,
            on_invalid: oi,
        } => {
            let _ = write!(out, ", step: {}", quote(step));
            on_invalid(&mut out, oi);
        }
        Rule::DateShift {
            domain,
            max_days,
            key,
            on_invalid: oi,
        } => {
            let _ = write!(out, ", domain: {domain}, max_days: {max_days}");
            if let Some(k) = key {
                let _ = write!(out, ", key: {k}");
            }
            on_invalid(&mut out, oi);
        }
        Rule::Digits {
            domain,
            tail_digits,
            on_invalid: oi,
        } => {
            let _ = write!(out, ", domain: {domain}");
            if let Some(n) = tail_digits {
                let _ = write!(out, ", tail_digits: {n}");
            }
            on_invalid(&mut out, oi);
        }
        Rule::Fake { kind, domain } => {
            let _ = write!(out, ", kind: {}, domain: {domain}", kind.name());
        }
        Rule::Categorical { domain, values } => {
            let list: Vec<String> = values.iter().map(|v| quote(v)).collect();
            let _ = write!(out, ", domain: {domain}, values: [{}]", list.join(", "));
        }
        Rule::Plugin {
            name,
            sha256,
            domain,
        } => {
            let _ = write!(out, ", name: {name}, sha256: '{sha256}', domain: {domain}");
        }
    }
    out + " }"
}

impl Catalog {
    /// Renders a commented draft policy. The result always parses as a policy.
    pub fn discover(&self) -> String {
        let mut out = String::from(
            "# Draft generated by `cloak discover` from catalog metadata only; no rows were read.\n\
             # Review every rule. Lines marked REVIEW need a human decision before use.\n\
             version: 1\ntables:\n",
        );
        for (table, columns) in draft(self) {
            let _ = writeln!(out, "  {table}:");
            for (column, (rule, note)) in columns {
                let _ = write!(out, "    {column}: {}", render_rule(&rule));
                if let Some(note) = note {
                    let _ = write!(out, "  # {note}");
                }
                out.push('\n');
            }
        }
        out
    }
}

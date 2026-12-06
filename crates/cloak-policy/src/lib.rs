//! Policy-as-code for CloakDB: which transformer each column gets.
//!
//! The transformer vocabulary follows Neosync's (passthrough, null, column
//! default, hash, numeric noise, character scramble, ...), adapted for
//! commercial and operational data: every numeric transformer works in exact
//! decimal arithmetic, and keyed transformers can follow an *entity key*
//! column so related values move together (all prices of one supplier get the
//! same factor, all dates of one contract the same shift).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

mod catalog;
mod discover;
mod drift;
pub use catalog::{Catalog, ColumnInfo, Report};
pub use drift::{Change, ChangeKind};

pub const MAX_POLICY_BYTES: usize = 256 * 1024;
pub const REDACTION: &str = "[redacted]";

#[derive(Debug, Error)]
pub enum Error {
    #[error("policy exceeds the size limit")]
    TooLarge,
    #[error("invalid policy YAML or unknown property: {0}")]
    Syntax(String),
    #[error("invalid policy: {0}")]
    Invalid(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u32,
    tables: BTreeMap<String, BTreeMap<String, Rule>>,
    #[serde(default)]
    risk: Option<RiskSettings>,
}

#[derive(Default)]
pub struct EffectiveOrigins {
    pub risk_k_explicit: bool,
    pub on_invalid_explicit: BTreeSet<(String, String)>,
}

/// Optional re-identification analysis settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskSettings {
    /// Minimum acceptable equivalence-class size.
    #[serde(default = "default_k")]
    pub k: u32,
    /// Quasi-identifier columns per table. Tables not listed use their `keep`
    /// columns, minus id-like names.
    #[serde(default)]
    pub quasi_identifiers: BTreeMap<String, Vec<String>>,
}

const fn default_k() -> u32 {
    5
}

impl Default for RiskSettings {
    fn default() -> Self {
        Self {
            k: default_k(),
            quasi_identifiers: BTreeMap::new(),
        }
    }
}

/// One column rule. Every column of every declared table needs exactly one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    /// Passthrough: emit the source value unchanged.
    Keep,
    /// Emit NULL.
    SetNull,
    /// Leave the column out of the load so the target's DEFAULT applies.
    Default,
    /// Replace non-null values with `[redacted]`.
    Redact,
    /// Replace non-null values with a fixed value.
    Constant { value: String },
    /// Keyed BLAKE3 pseudonym, 64 hex characters. Equal inputs stay equal.
    Token { domain: String },
    /// Multiply a number by a keyed factor in `[1 + min_pct/100, 1 + max_pct/100]`.
    Noise {
        domain: String,
        min_pct: i32,
        max_pct: i32,
        /// Decimal places of the result; default: those of the input.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decimals: Option<u8>,
        /// Column whose value selects the factor, so related rows share it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        #[serde(default)]
        on_invalid: OnInvalid,
    },
    /// Generalise a number to the nearest multiple of `step` (e.g. "1000", "0.5").
    Round {
        step: String,
        #[serde(default)]
        on_invalid: OnInvalid,
    },
    /// Shift a date or timestamp by a keyed number of days in `[-max_days, max_days]`.
    DateShift {
        domain: String,
        max_days: u32,
        /// Column whose value selects the shift, so intervals within one
        /// entity (order date → delivery date) are preserved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        #[serde(default)]
        on_invalid: OnInvalid,
    },
    /// Permute letters among letters and digits among digits, keeping case,
    /// punctuation and length. A bijection: unique codes stay unique.
    Scramble {
        domain: String,
        /// Limit to one character class, e.g. `digits` keeps a `SUP-` prefix.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        only: Option<CharClass>,
    },
    /// Format-preserving FF1 permutation of the digits. Unique and deterministic.
    Digits {
        domain: String,
        /// Permute only the last N digits (prefixes such as a plant code stay).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tail_digits: Option<u8>,
        #[serde(default)]
        on_invalid: OnInvalid,
    },
    /// Deterministic realistic replacement from embedded dictionaries.
    Fake { kind: FakeKind, domain: String },
    /// Deterministic pick from a fixed list.
    Categorical { domain: String, values: Vec<String> },
    /// A WebAssembly plugin, pinned by the SHA-256 of its module; keyed per
    /// run and domain like the built-in rules.
    Plugin {
        name: String,
        sha256: String,
        domain: String,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnInvalid {
    /// Stop the run (default): bad source data is surfaced, never silently passed.
    #[default]
    Reject,
    SetNull,
    Redact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharClass {
    Digits,
    Letters,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FakeKind {
    /// "Anadolu Makina Sanayi ve Ticaret A.Ş." style company names.
    CompanyName,
    /// Turkish filler text of roughly the source length.
    Text,
}

impl FakeKind {
    pub const fn name(self) -> &'static str {
        match self {
            FakeKind::CompanyName => "company_name",
            FakeKind::Text => "text",
        }
    }

    pub fn to_faker(self) -> cloak_faker::FakeKind {
        match self {
            FakeKind::CompanyName => cloak_faker::FakeKind::CompanyName,
            FakeKind::Text => cloak_faker::FakeKind::Text,
        }
    }
}

impl Rule {
    /// Short label used in plans, run statistics and audit reports.
    pub fn label(&self) -> String {
        match self {
            Rule::Keep => "keep".into(),
            Rule::SetNull => "set_null".into(),
            Rule::Default => "default".into(),
            Rule::Redact => "redact".into(),
            Rule::Constant { .. } => "constant".into(),
            Rule::Token { .. } => "token".into(),
            Rule::Noise { .. } => "noise".into(),
            Rule::Round { .. } => "round".into(),
            Rule::DateShift { .. } => "date_shift".into(),
            Rule::Scramble { .. } => "scramble".into(),
            Rule::Digits { .. } => "digits".into(),
            Rule::Fake { kind, .. } => format!("fake:{}", kind.name()),
            Rule::Categorical { .. } => "categorical".into(),
            Rule::Plugin { name, .. } => format!("plugin:{name}"),
        }
    }

    /// Whether equal inputs give equal outputs, so foreign keys survive.
    pub fn preserves_equality(&self) -> bool {
        match self {
            Rule::Keep | Rule::Token { .. } | Rule::Digits { .. } => true,
            // Keyed by another column, equal inputs may map differently.
            Rule::Noise { key, .. } | Rule::DateShift { key, .. } => key.is_none(),
            Rule::Scramble { .. } | Rule::Fake { .. } | Rule::Categorical { .. } => true,
            // No imports: the output is a function of the key and the value.
            Rule::Plugin { .. } => true,
            Rule::Round { .. } => true,
            Rule::SetNull | Rule::Default | Rule::Redact | Rule::Constant { .. } => false,
        }
    }

    /// Column this rule reads besides its own, if any.
    pub fn key_column(&self) -> Option<&str> {
        match self {
            Rule::Noise { key, .. } | Rule::DateShift { key, .. } => key.as_deref(),
            _ => None,
        }
    }
}

pub(crate) fn identifier(value: &str, max: usize) -> bool {
    let mut bytes = value.bytes();
    value.len() <= max
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) fn qualified(value: &str) -> bool {
    value
        .split_once('.')
        .is_some_and(|(schema, table)| identifier(schema, 63) && identifier(table, 63))
}

/// A plain positive decimal such as `1000`, `0.5` or `0.05`.
fn positive_decimal(text: &str) -> bool {
    let (int, frac) = text.split_once('.').unwrap_or((text, ""));
    !int.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && frac.bytes().all(|b| b.is_ascii_digit())
        && text.len() <= 30
        && text.bytes().any(|b| (b'1'..=b'9').contains(&b))
        && !(text.contains('.') && frac.is_empty())
}

fn validate_rule(
    location: &str,
    rule: &Rule,
    columns: &BTreeMap<String, Rule>,
) -> Result<(), Error> {
    let invalid = |reason: &str| Err(Error::Invalid(format!("{location}: {reason}")));
    let domain = match rule {
        Rule::Token { domain }
        | Rule::Noise { domain, .. }
        | Rule::DateShift { domain, .. }
        | Rule::Scramble { domain, .. }
        | Rule::Digits { domain, .. }
        | Rule::Fake { domain, .. }
        | Rule::Categorical { domain, .. }
        | Rule::Plugin { domain, .. } => Some(domain),
        _ => None,
    };
    if domain.is_some_and(|d| !identifier(d, 63)) {
        return invalid("domain must be a lowercase identifier");
    }
    if let Some(key) = rule.key_column() {
        if !columns.contains_key(key) {
            return invalid("key must name another column of the same table");
        }
        if location.ends_with(&format!(".{key}")) {
            return invalid("key must name another column, not this one");
        }
    }
    match rule {
        Rule::Constant { value } if value.len() > 1024 || value.contains(['\0', '\n', '\r']) => {
            invalid("constant must be a single line of at most 1024 bytes")
        }
        Rule::Noise {
            min_pct,
            max_pct,
            decimals,
            ..
        } => {
            if *min_pct < -99 || *max_pct > 1000 || min_pct > max_pct {
                return invalid("noise needs -99 <= min_pct <= max_pct <= 1000");
            }
            if decimals.is_some_and(|d| d > 18) {
                return invalid("decimals must be at most 18");
            }
            Ok(())
        }
        Rule::Round { step, .. } if !positive_decimal(step) => {
            invalid("step must be a positive decimal such as \"1000\" or \"0.5\"")
        }
        Rule::DateShift { max_days, .. } if *max_days == 0 || *max_days > 36_500 => {
            invalid("max_days must be between 1 and 36500")
        }
        Rule::Digits { tail_digits, .. } if tail_digits.is_some_and(|n| n < 6) => {
            invalid("tail_digits must be at least 6 (FF1 minimum domain)")
        }
        Rule::Plugin { name, sha256, .. } => {
            let name_ok = (1..=64).contains(&name.len())
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                });
            if !name_ok {
                return invalid("plugin name must be 1 to 64 of a-z, 0-9, '_' and '-'");
            }
            if sha256.len() != 64
                || !sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return invalid("plugin sha256 must be 64 lowercase hex digits");
            }
            Ok(())
        }
        Rule::Categorical { values, .. } => {
            if values.is_empty() || values.len() > 1000 {
                return invalid("categorical needs between 1 and 1000 values");
            }
            if values
                .iter()
                .any(|v| v.len() > 256 || v.contains(['\0', '\n', '\r']))
            {
                return invalid("categorical values must be single lines of at most 256 bytes");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse_with(bytes, |_| ()).map(|(policy, ())| policy)
    }

    /// Resolve the same policy used by execution and record default provenance.
    pub fn parse_effective(bytes: &[u8]) -> Result<(Self, EffectiveOrigins), Error> {
        Self::parse_with(bytes, |yaml| {
            let mut origins = EffectiveOrigins {
                risk_k_explicit: yaml.get("risk").and_then(|risk| risk.get("k")).is_some(),
                ..EffectiveOrigins::default()
            };
            if let Some(tables) = yaml
                .get("tables")
                .and_then(serde_yaml_ng::Value::as_mapping)
            {
                for (table, columns) in tables {
                    let (Some(table), Some(columns)) = (table.as_str(), columns.as_mapping())
                    else {
                        continue;
                    };
                    for (column, rule) in columns {
                        if let Some(column) = column.as_str()
                            && rule.get("on_invalid").is_some()
                        {
                            origins
                                .on_invalid_explicit
                                .insert((table.into(), column.into()));
                        }
                    }
                }
            }
            origins
        })
    }

    fn parse_with<T>(
        bytes: &[u8],
        inspect: impl FnOnce(&serde_yaml_ng::Value) -> T,
    ) -> Result<(Self, T), Error> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(Error::TooLarge);
        }
        // A YAML mapping rejects duplicate keys before deserializing into BTreeMap.
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_slice(bytes)
            .map_err(|error| Error::Syntax(location_only(&error)))?;
        reject_extra_fields_on_bare_actions(&yaml)?;
        if yaml
            .get("risk")
            .is_some_and(|r| r.as_mapping().is_some_and(|m| m.is_empty()))
        {
            return Err(Error::Invalid(
                "risk: expected settings or remove the section".into(),
            ));
        }
        let metadata = inspect(&yaml);
        let policy: Self =
            serde_yaml_ng::from_value(yaml).map_err(|error| Error::Syntax(error.to_string()))?;
        if policy.version != 1 || policy.tables.is_empty() {
            return Err(Error::Invalid(
                "expected version 1 and at least one table".into(),
            ));
        }
        for (table, columns) in &policy.tables {
            if !qualified(table) || columns.is_empty() {
                return Err(Error::Invalid(format!(
                    "{table}: expected a lowercase schema.table with declared columns"
                )));
            }
            if columns.values().all(|r| *r == Rule::Default) {
                return Err(Error::Invalid(format!(
                    "{table}: at least one column must be loaded (not all default)"
                )));
            }
            for (column, rule) in columns {
                if !identifier(column, 63) {
                    return Err(Error::Invalid(format!(
                        "{table}.{column}: unsupported column identifier"
                    )));
                }
                validate_rule(&format!("{table}.{column}"), rule, columns)?;
            }
        }
        if let Some(risk) = &policy.risk {
            if !(2..=1000).contains(&risk.k) {
                return Err(Error::Invalid("risk.k must be between 2 and 1000".into()));
            }
            for (table, columns) in &risk.quasi_identifiers {
                let Some(rules) = policy.tables.get(table) else {
                    return Err(Error::Invalid(format!(
                        "risk.quasi_identifiers: {table} is not a policy table"
                    )));
                };
                if columns.is_empty() || columns.iter().any(|c| !rules.contains_key(c)) {
                    return Err(Error::Invalid(format!(
                        "risk.quasi_identifiers.{table}: list existing policy columns"
                    )));
                }
            }
        }
        Ok((policy, metadata))
    }

    /// Risk settings, if the policy declares a `risk` section.
    pub fn risk(&self) -> Option<&RiskSettings> {
        self.risk.as_ref()
    }

    pub fn tables(&self) -> &BTreeMap<String, BTreeMap<String, Rule>> {
        &self.tables
    }

    /// Renders tables and risk settings as policy YAML, then validates the
    /// result by parsing it. Used by editors so there is one serializer.
    pub fn render(
        tables: &BTreeMap<String, BTreeMap<String, Rule>>,
        risk: Option<&RiskSettings>,
    ) -> Result<String, Error> {
        use std::fmt::Write;
        let mut out = String::from("version: 1\ntables:\n");
        for (table, columns) in tables {
            let _ = writeln!(out, "  {table}:");
            for (column, rule) in columns {
                let _ = writeln!(out, "    {column}: {}", discover::render_rule(rule));
            }
        }
        if let Some(risk) = risk {
            let _ = writeln!(out, "risk:\n  k: {}", risk.k);
            if !risk.quasi_identifiers.is_empty() {
                out.push_str("  quasi_identifiers:\n");
                for (table, columns) in &risk.quasi_identifiers {
                    let _ = writeln!(out, "    {table}: [{}]", columns.join(", "));
                }
            }
        }
        Policy::parse(out.as_bytes())?;
        Ok(out)
    }
}

/// serde ignores extra keys on unit variants of internally tagged enums, so
/// `{action: keep, domain: x}` would silently parse. Check those by hand.
fn reject_extra_fields_on_bare_actions(yaml: &serde_yaml_ng::Value) -> Result<(), Error> {
    let Some(tables) = yaml.get("tables").and_then(|t| t.as_mapping()) else {
        return Ok(());
    };
    for (table, columns) in tables {
        let Some(columns) = columns.as_mapping() else {
            continue;
        };
        for (column, rule) in columns {
            let Some(rule) = rule.as_mapping() else {
                continue;
            };
            let bare = rule
                .get("action")
                .and_then(|a| a.as_str())
                .is_some_and(|a| matches!(a, "keep" | "set_null" | "redact" | "default"));
            if bare && rule.len() != 1 {
                return Err(Error::Invalid(format!(
                    "{}.{}: keep, set_null, default and redact take no options",
                    table.as_str().unwrap_or("?"),
                    column.as_str().unwrap_or("?")
                )));
            }
        }
    }
    Ok(())
}

/// YAML syntax errors can echo document fragments; report the position only.
fn location_only(error: &serde_yaml_ng::Error) -> String {
    match error.location() {
        Some(at) => format!("syntax error at line {}, column {}", at.line(), at.column()),
        None => "syntax error".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(rule: &str) -> Result<Policy, Error> {
        Policy::parse(
            format!("version: 1\ntables:\n  public.t:\n    id: {{action: keep}}\n    c: {rule}\n")
                .as_bytes(),
        )
    }

    #[test]
    fn accepts_every_action() {
        for rule in [
            "{action: keep}",
            "{action: set_null}",
            "{action: default}",
            "{action: redact}",
            "{action: constant, value: 'gizli'}",
            "{action: token, domain: d}",
            "{action: noise, domain: price, min_pct: -10, max_pct: 10}",
            "{action: noise, domain: price, min_pct: -5, max_pct: 5, decimals: 2, key: id, on_invalid: set_null}",
            "{action: round, step: '1000'}",
            "{action: round, step: '0.05'}",
            "{action: date_shift, domain: d, max_days: 30, key: id}",
            "{action: scramble, domain: d}",
            "{action: scramble, domain: d, only: digits}",
            "{action: digits, domain: d, tail_digits: 7, on_invalid: redact}",
            "{action: fake, kind: company_name, domain: supplier}",
            "{action: fake, kind: text, domain: notes}",
            "{action: categorical, domain: d, values: [A, B, C]}",
        ] {
            assert!(parse(rule).is_ok(), "{rule}: {:?}", parse(rule).err());
        }
    }

    #[test]
    fn rejects_bad_options() {
        for rule in [
            "{action: noise, domain: d, min_pct: 10, max_pct: -10}",
            "{action: noise, domain: d, min_pct: -100, max_pct: 0}",
            "{action: noise, domain: d, min_pct: 0, max_pct: 5, key: missing}",
            "{action: noise, domain: d, min_pct: 0, max_pct: 5, key: c}",
            "{action: round, step: '0'}",
            "{action: round, step: '-5'}",
            "{action: round, step: '1e3'}",
            "{action: date_shift, domain: d, max_days: 0}",
            "{action: digits, domain: d, tail_digits: 3}",
            "{action: categorical, domain: d, values: []}",
            "{action: fake, kind: full_name, domain: d}",
            "{action: encrypt, domain: d}",
            "{action: token, domain: Bad}",
            "{action: keep, domain: d}",
            "{action: default, value: 1}",
        ] {
            assert!(parse(rule).is_err(), "{rule}");
        }
    }

    #[test]
    fn render_round_trips() {
        let text = "version: 1\ntables:\n  public.t:\n    a: {action: noise, domain: p, min_pct: -3, max_pct: 7, decimals: 2, key: b}\n    b: {action: categorical, domain: c, values: ['x y', 'z']}\n    c: {action: constant, value: 'n/a'}\n    d: {action: default}\nrisk:\n  k: 3\n  quasi_identifiers:\n    public.t: [b]\n";
        let policy = Policy::parse(text.as_bytes()).unwrap();
        let rendered = Policy::render(policy.tables(), policy.risk()).unwrap();
        let again = Policy::parse(rendered.as_bytes()).unwrap();
        assert_eq!(again.tables(), policy.tables());
        assert_eq!(again.risk(), policy.risk());
    }

    #[test]
    fn risk_section_is_validated() {
        let base = "version: 1\ntables:\n  public.t:\n    city: {action: keep}\n";
        let ok = format!("{base}risk:\n  k: 10\n  quasi_identifiers:\n    public.t: [city]\n");
        assert_eq!(Policy::parse(ok.as_bytes()).unwrap().risk().unwrap().k, 10);
        for bad in [
            "risk:\n  k: 1\n",
            "risk:\n  quasi_identifiers:\n    public.other: [city]\n",
            "risk:\n  quasi_identifiers:\n    public.t: [missing]\n",
            "risk:\n  unknown: 1\n",
        ] {
            assert!(
                Policy::parse(format!("{base}{bad}").as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_columns_and_all_default_tables() {
        let dup =
            b"version: 1\ntables:\n  public.t:\n    a: {action: keep}\n    a: {action: set_null}\n";
        assert!(Policy::parse(dup).is_err());
        let all_default = b"version: 1\ntables:\n  public.t:\n    a: {action: default}\n";
        assert!(Policy::parse(all_default).is_err());
    }
}

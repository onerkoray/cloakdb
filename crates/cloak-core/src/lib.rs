//! Streaming transformation engine.
//!
//! Reads a PostgreSQL text COPY stream (or a plain-format `pg_dump` script),
//! applies the column rules of a [`Policy`], and writes SQL that loads inside a
//! single transaction. `COMMIT` is written only after the whole input has been
//! validated, so a truncated or rejected stream always rolls back.
//!
//! Memory is bounded by one input line (max 1 MiB) plus per-table transformer
//! state; it does not grow with the size of the dump.

#[cfg(feature = "plugins")]
pub mod plugin;
pub mod risk;
pub mod transforms;

pub use risk::{RiskAnalyzer, RiskReport, Severity};

use std::time::{SystemTime, UNIX_EPOCH};

use cloak_crypto::{FpeFormat, FpeTransformer, RootKey, Tokenizer};
use cloak_faker::{Faker, Keyed};
use cloak_policy::{CharClass, OnInvalid, Policy, REDACTION, Rule};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::{self, BufRead, Read, Write};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_LINE: u64 = 1024 * 1024;
const NULL: &[u8] = b"\\N";
const END: &str = "\\.";

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0:?}")]
    Io(io::ErrorKind),
    #[error("rejected input at line {line}: {reason}")]
    Input { line: u64, reason: &'static str },
    #[error("re-identification risk at or above '{0}': COMMIT withheld, the load rolls back")]
    RiskGate(&'static str),
}

/// Optional behaviour for [`transform_with`].
#[derive(Default)]
pub struct Options<'a> {
    pub format: InputFormat,
    /// Feed every output row to this analyser.
    pub risk: Option<&'a mut RiskAnalyzer>,
    /// Withhold `COMMIT` when a risk finding reaches this severity.
    pub risk_gate: Option<Severity>,
}

fn io_kind(error: io::Error) -> Error {
    Error::Io(error.kind())
}

/// Accepted input framing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InputFormat {
    /// Only `COPY ... FROM stdin;` blocks. Anything else is rejected.
    #[default]
    Copy,
    /// Plain-format `pg_dump` output: SQL outside COPY blocks passes through
    /// unchanged, every COPY block must match the policy.
    PgDump,
}

/// Per-column counters for the audit report. Never contains values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnStats {
    pub table: String,
    pub column: String,
    pub rule: String,
    pub nulls: u64,
    pub transformed: u64,
    pub invalid: u64,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub tables: usize,
    pub rows: u64,
    pub passthrough_lines: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    /// BLAKE3 of the exact output bytes; binds an audit report to its output.
    pub output_blake3: String,
    pub columns: Vec<ColumnStats>,
}

enum Prepared {
    Keep,
    SetNull,
    Redact,
    Constant(Vec<u8>),
    Token(Tokenizer),
    Fpe(Box<FpeTransformer>, OnInvalid),
    Fake(Faker),
    Noise {
        keyed: Keyed,
        min_pct: i32,
        max_pct: i32,
        decimals: Option<u8>,
        on_invalid: OnInvalid,
    },
    Round {
        step: String,
        on_invalid: OnInvalid,
    },
    DateShift {
        keyed: Keyed,
        max_days: u32,
        on_invalid: OnInvalid,
    },
    Categorical {
        keyed: Keyed,
        values: Vec<String>,
    },
    #[cfg(feature = "plugins")]
    Plugin(Box<std::cell::RefCell<plugin::PluginInstance>>),
}

impl Prepared {
    /// `None` for `default` columns, which are left out of the load.
    fn new(rule: &Rule, root: &RootKey) -> Result<Option<Self>, &'static str> {
        Ok(Some(match rule {
            Rule::Default => return Ok(None),
            Rule::Keep => Prepared::Keep,
            Rule::SetNull => Prepared::SetNull,
            Rule::Redact => Prepared::Redact,
            Rule::Constant { value } => {
                let mut escaped = Vec::new();
                escape_into(&mut escaped, value.as_bytes());
                Prepared::Constant(escaped)
            }
            Rule::Token { domain } => Prepared::Token(Tokenizer::new(root, domain)),
            Rule::Digits {
                domain,
                tail_digits,
                on_invalid,
            } => Prepared::Fpe(
                Box::new(FpeTransformer::new(
                    root,
                    domain,
                    FpeFormat::Digits { tail: *tail_digits },
                )),
                *on_invalid,
            ),
            Rule::Scramble { domain, only } => Prepared::Fpe(
                Box::new(FpeTransformer::new(
                    root,
                    domain,
                    FpeFormat::Scramble {
                        digits: *only != Some(CharClass::Letters),
                        letters: *only != Some(CharClass::Digits),
                    },
                )),
                OnInvalid::Reject,
            ),
            Rule::Fake { kind, domain } => {
                Prepared::Fake(Faker::new(root, domain, kind.to_faker()))
            }
            Rule::Noise {
                domain,
                min_pct,
                max_pct,
                decimals,
                on_invalid,
                ..
            } => Prepared::Noise {
                keyed: Keyed::new(root, domain, "noise"),
                min_pct: *min_pct,
                max_pct: *max_pct,
                decimals: *decimals,
                on_invalid: *on_invalid,
            },
            Rule::Round { step, on_invalid } => Prepared::Round {
                step: step.clone(),
                on_invalid: *on_invalid,
            },
            Rule::DateShift {
                domain,
                max_days,
                on_invalid,
                ..
            } => Prepared::DateShift {
                keyed: Keyed::new(root, domain, "date_shift"),
                max_days: *max_days,
                on_invalid: *on_invalid,
            },
            Rule::Categorical { domain, values } => Prepared::Categorical {
                keyed: Keyed::new(root, domain, "categorical"),
                values: values.clone(),
            },
            #[cfg(feature = "plugins")]
            Rule::Plugin {
                name,
                sha256,
                domain,
            } => Prepared::Plugin(Box::new(std::cell::RefCell::new(
                plugin::PluginInstance::new(name, sha256, root, domain).map_err(|e| {
                    // Load errors are rare and operator-facing; keep the detail.
                    &*Box::leak(e.into_boxed_str())
                })?,
            ))),
            #[cfg(not(feature = "plugins"))]
            Rule::Plugin { .. } => return Err("plugins are not available in this build"),
        }))
    }
}

struct Column {
    prepared: Option<Prepared>,
    /// Field index of the entity key column, for keyed noise and date shifts.
    key: Option<usize>,
    stats: usize,
}

/// Counts and hashes everything written, so the report can name the output.
struct Tee<W> {
    inner: W,
    hasher: blake3::Hasher,
    bytes: u64,
}

impl<W: Write> Write for Tee<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// Accept the canonical escapes emitted by COPY TO for the supported UTF-8 text format.
fn unescape(value: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut decoded = Zeroizing::new(Vec::with_capacity(value.len()));
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        decoded.push(match bytes.next() {
            Some(b'\\') => b'\\',
            Some(b'b') => 8,
            Some(b'f') => 12,
            Some(b'n') => b'\n',
            Some(b'r') => b'\r',
            Some(b't') => b'\t',
            Some(b'v') => 11,
            _ => return Err("unsupported COPY text escape"),
        });
    }
    Ok(decoded)
}

/// Appends generated bytes escaped for COPY text format.
fn escape_into(output: &mut Vec<u8>, value: &[u8]) {
    for byte in value {
        match byte {
            b'\\' => output.extend_from_slice(b"\\\\"),
            b'\n' => output.extend_from_slice(b"\\n"),
            b'\r' => output.extend_from_slice(b"\\r"),
            b'\t' => output.extend_from_slice(b"\\t"),
            8 => output.extend_from_slice(b"\\b"),
            12 => output.extend_from_slice(b"\\f"),
            11 => output.extend_from_slice(b"\\v"),
            _ => output.push(*byte),
        }
    }
}

fn header(line: &str) -> Option<(&str, Vec<&str>)> {
    let (table, columns) = line.strip_prefix("COPY ")?.split_once(" (")?;
    Some((
        table,
        columns.strip_suffix(") FROM stdin;")?.split(", ").collect(),
    ))
}

/// Transforms `input` into `output` under `policy` with run key `root`.
pub fn transform(
    input: impl BufRead,
    output: impl Write,
    policy: &Policy,
    root: &RootKey,
    format: InputFormat,
) -> Result<Summary, Error> {
    transform_with(
        input,
        output,
        policy,
        root,
        Options {
            format,
            ..Options::default()
        },
    )
}

/// [`transform`] with risk analysis and gating.
pub fn transform_with(
    input: impl BufRead,
    output: impl Write,
    policy: &Policy,
    root: &RootKey,
    options: Options,
) -> Result<Summary, Error> {
    let mut output = Tee {
        inner: output,
        hasher: blake3::Hasher::new(),
        bytes: 0,
    };
    let mut summary = run(input, &mut output, policy, root, options)?;
    output.flush().map_err(io_kind)?;
    summary.output_bytes = output.bytes;
    summary.output_blake3 = output.hasher.finalize().to_hex().to_string();
    Ok(summary)
}

fn run(
    mut input: impl BufRead,
    output: &mut impl Write,
    policy: &Policy,
    root: &RootKey,
    options: Options,
) -> Result<Summary, Error> {
    let Options {
        format,
        mut risk,
        risk_gate,
    } = options;
    let mut seen = BTreeSet::new();
    let mut active: Option<TableTransformer> = None;
    let mut summary = Summary::default();
    let mut buffer = Zeroizing::new(Vec::with_capacity(64 * 1024));
    let mut line_number = 0;
    output.write_all(b"BEGIN;\n").map_err(io_kind)?;
    loop {
        buffer.fill(0);
        buffer.clear();
        let length = (&mut input)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buffer)
            .map_err(io_kind)?;
        if length == 0 {
            break;
        }
        summary.input_bytes += length as u64;
        line_number += 1;
        let reject = |reason| Error::Input {
            line: line_number,
            reason,
        };
        if length as u64 > MAX_LINE || buffer.last() != Some(&b'\n') {
            return Err(reject("oversize or unterminated line"));
        }
        let line =
            std::str::from_utf8(&buffer[..length - 1]).map_err(|_| reject("expected UTF-8"))?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(['\0', '\r']) {
            return Err(reject("unexpected control character"));
        }

        if let Some(table) = active.as_mut() {
            if line == END {
                output.write_all(b"\\.\n").map_err(io_kind)?;
                summary
                    .columns
                    .extend(active.take().expect("active").into_stats());
                continue;
            }
            let bytes = table.transform(line).map_err(reject)?;
            output.write_all(bytes).map_err(io_kind)?;
            if let Some(risk) = risk.as_deref_mut() {
                risk.row(&table.fields());
            }
            summary.rows += 1;
            continue;
        }

        // Any line that looks like COPY must parse and match the policy, even
        // in pg_dump mode: passing an unrecognised COPY block through would
        // leak its data rows verbatim.
        if format == InputFormat::PgDump && !line.starts_with("COPY ") {
            output.write_all(line.as_bytes()).map_err(io_kind)?;
            output.write_all(b"\n").map_err(io_kind)?;
            summary.passthrough_lines += 1;
            continue;
        }

        let (table, names) = header(line).ok_or_else(|| reject("expected COPY header"))?;
        let transformer = TableTransformer::new(policy, root, table, &names).map_err(reject)?;
        if !seen.insert(transformer.table.clone()) {
            return Err(reject("duplicate table"));
        }
        if let Some(risk) = risk.as_deref_mut() {
            risk.begin_table(&transformer.table.clone(), &transformer);
        }
        writeln!(output, "{}", transformer.copy_header()).map_err(io_kind)?;
        active = Some(transformer);
        summary.tables += 1;
    }

    if active.is_some() || seen.len() != policy.tables().len() {
        return Err(Error::Input {
            line: line_number,
            reason: "incomplete table coverage",
        });
    }
    if let (Some(risk), Some(level)) = (risk.as_deref(), risk_gate)
        && risk.report().reaches(level)
    {
        return Err(Error::RiskGate(level.as_str()));
    }
    output.write_all(b"COMMIT;\n").map_err(io_kind)?;
    Ok(summary)
}

/// Transforms the rows of one table under its policy rules. Shared by the
/// stream engine and the server's database-to-database jobs.
pub struct TableTransformer {
    table: String,
    columns: Vec<Column>,
    /// Columns that are written, in order, with their rules.
    outputs: Vec<(String, Rule)>,
    stats: Vec<ColumnStats>,
    row: Row,
}

impl TableTransformer {
    /// `names` are the source columns in stream order; they must match the
    /// policy's columns for `table` exactly.
    pub fn new(
        policy: &Policy,
        root: &RootKey,
        table: &str,
        names: &[&str],
    ) -> Result<Self, &'static str> {
        let (table, declared) = policy
            .tables()
            .get_key_value(table)
            .ok_or("table is absent from policy")?;
        if names.len() != declared.len()
            || names.iter().collect::<BTreeSet<_>>().len() != names.len()
        {
            return Err("columns differ from policy");
        }
        let index: BTreeMap<&str, usize> = names.iter().enumerate().map(|(i, n)| (*n, i)).collect();
        let mut columns = Vec::with_capacity(names.len());
        let mut outputs = Vec::new();
        let mut stats = Vec::with_capacity(names.len());
        for name in names {
            let (name, rule) = declared
                .get_key_value(*name)
                .ok_or("column is absent from policy")?;
            stats.push(ColumnStats {
                table: table.clone(),
                column: name.clone(),
                rule: rule.label(),
                nulls: 0,
                transformed: 0,
                invalid: 0,
            });
            let prepared = Prepared::new(rule, root)?;
            if prepared.is_some() {
                outputs.push((name.clone(), rule.clone()));
            }
            columns.push(Column {
                prepared,
                key: rule.key_column().and_then(|k| index.get(k).copied()),
                stats: stats.len() - 1,
            });
        }
        Ok(Self {
            table: table.clone(),
            columns,
            outputs,
            stats,
            row: Row::default(),
        })
    }

    pub fn table(&self) -> &str {
        &self.table
    }

    /// Output column names; `default` columns are left out.
    pub fn output_columns(&self) -> Vec<&str> {
        self.outputs.iter().map(|(n, _)| n.as_str()).collect()
    }

    pub(crate) fn risk_columns(&self) -> Vec<(&String, &Rule)> {
        self.outputs.iter().map(|(n, r)| (n, r)).collect()
    }

    /// `COPY "schema"."table" ("a", "b") FROM stdin;`
    pub fn copy_header(&self) -> String {
        let (schema, name) = self.table.split_once('.').expect("validated policy table");
        let quoted = self
            .outputs
            .iter()
            .map(|(column, _)| format!("\"{column}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("COPY \"{schema}\".\"{name}\" ({quoted}) FROM stdin;")
    }

    /// Transforms one COPY text row (without its newline). The returned bytes
    /// end with a newline and stay valid until the next call.
    pub fn transform(&mut self, line: &str) -> Result<&[u8], &'static str> {
        self.row.build(line, &self.columns, &mut self.stats)?;
        Ok(&self.row.bytes)
    }

    /// The last transformed row, as returned by [`TableTransformer::transform`].
    pub fn last_row(&self) -> &[u8] {
        &self.row.bytes
    }

    /// Output fields of the last transformed row, COPY-escaped.
    pub fn fields(&self) -> Vec<&[u8]> {
        self.row
            .ends
            .iter()
            .scan(0, |start, end| {
                let field = &self.row.bytes[*start..*end];
                *start = end + 1;
                Some(field)
            })
            .collect()
    }

    pub fn into_stats(self) -> Vec<ColumnStats> {
        self.stats
    }
}

/// One output row, built in memory so that the risk analyser sees exactly
/// the fields staging will receive. Reused across rows and zeroized on drop.
#[derive(Default)]
struct Row {
    bytes: Zeroizing<Vec<u8>>,
    /// End offset of each field in `bytes`.
    ends: Vec<usize>,
}

impl Row {
    fn build(
        &mut self,
        line: &str,
        columns: &[Column],
        stats: &mut [ColumnStats],
    ) -> Result<(), &'static str> {
        self.bytes.fill(0);
        self.bytes.clear();
        self.ends.clear();
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < columns.len() {
            return Err("row has too few columns");
        }
        if fields.len() > columns.len() {
            return Err("row has too many columns");
        }
        let output = &mut *self.bytes;
        let mut first = true;
        for (field, column) in fields.iter().zip(columns) {
            let Some(prepared) = &column.prepared else {
                stats[column.stats].transformed += 1;
                continue;
            };
            if !first {
                output.push(b'\t');
            }
            first = false;
            let stat = &mut stats[column.stats];
            if field.as_bytes() == NULL {
                output.extend_from_slice(NULL);
                stat.nulls += 1;
                self.ends.push(output.len());
                continue;
            }
            let decoded = unescape(field)?;
            let text = std::str::from_utf8(&decoded).map_err(|_| "expected UTF-8")?;
            // Keyed rules draw from the entity key column when one is set.
            let key: &[u8] = match column.key {
                Some(k) => fields[k].as_bytes(),
                None => &decoded,
            };
            let mut produced: Option<Vec<u8>> = None;
            let mut failed: Option<(OnInvalid, &'static str)> = None;
            match prepared {
                Prepared::Keep => output.extend_from_slice(field.as_bytes()),
                Prepared::SetNull => output.extend_from_slice(NULL),
                Prepared::Redact => output.extend_from_slice(REDACTION.as_bytes()),
                Prepared::Constant(value) => output.extend_from_slice(value),
                Prepared::Token(tokenizer) => output.extend_from_slice(&tokenizer.token(&decoded)),
                Prepared::Fake(faker) => produced = Some(faker.apply(&decoded).into_bytes()),
                Prepared::Fpe(fpe, on_invalid) => match fpe.apply(&decoded) {
                    Ok(value) => produced = Some(value),
                    Err(_) => {
                        failed = Some((
                            *on_invalid,
                            "value has too few digits for the digits transformer",
                        ))
                    }
                },
                Prepared::Noise {
                    keyed,
                    min_pct,
                    max_pct,
                    decimals,
                    on_invalid,
                } => {
                    match transforms::noise(
                        text,
                        &mut keyed.stream(key),
                        *min_pct,
                        *max_pct,
                        *decimals,
                    ) {
                        Some(value) => produced = Some(value.into_bytes()),
                        None => failed = Some((*on_invalid, "value is not a number")),
                    }
                }
                Prepared::Round { step, on_invalid } => match transforms::round(text, step) {
                    Some(value) => produced = Some(value.into_bytes()),
                    None => failed = Some((*on_invalid, "value is not a number")),
                },
                Prepared::DateShift {
                    keyed,
                    max_days,
                    on_invalid,
                } => match transforms::date_shift(text, &mut keyed.stream(key), *max_days) {
                    Some(value) => produced = Some(value.into_bytes()),
                    None => failed = Some((*on_invalid, "value is not a date or timestamp")),
                },
                Prepared::Categorical { keyed, values } => {
                    let pick = &values[keyed.stream(&decoded).below(values.len())];
                    produced = Some(pick.clone().into_bytes());
                }
                #[cfg(feature = "plugins")]
                Prepared::Plugin(instance) => match instance.borrow_mut().call(&decoded) {
                    Ok(value) => produced = Some(value),
                    Err(_) => return Err("the plugin failed on this value"),
                },
            }
            if let Some(value) = produced {
                escape_into(output, &Zeroizing::new(value));
            }
            match failed {
                Some((on_invalid, reason)) => {
                    stat.invalid += 1;
                    match on_invalid {
                        OnInvalid::Reject => return Err(reason),
                        OnInvalid::SetNull => output.extend_from_slice(NULL),
                        OnInvalid::Redact => output.extend_from_slice(REDACTION.as_bytes()),
                    }
                }
                None if !matches!(prepared, Prepared::Keep) => stat.transformed += 1,
                None => {}
            }
            self.ends.push(output.len());
        }
        output.push(b'\n');
        Ok(())
    }
}

/// RFC 3339 UTC timestamp without external crates.
pub fn timestamp(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

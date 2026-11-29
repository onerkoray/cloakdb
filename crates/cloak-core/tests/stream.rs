use cloak_core::{
    InputFormat, Options, RiskAnalyzer, Severity, Summary, transform, transform_with,
};
use cloak_crypto::RootKey;
use cloak_policy::Policy;
use std::collections::BTreeMap;
use std::io::Cursor;

const MINIMAL: &[u8] = include_bytes!("../../../examples/minimal/cloak.yaml");
const FIXTURE: &str = include_str!("../../../examples/minimal/stream.copy");
const TEDARIK_POLICY: &[u8] = include_bytes!("../../../examples/tedarik/cloak.yaml");
const TEDARIK_DUMP: &str = include_str!("../../../examples/tedarik/source.sql");

fn key() -> RootKey {
    RootKey::from_bytes_for_testing([9; 32])
}

fn run_with(
    policy: &[u8],
    source: &str,
    format: InputFormat,
) -> (Result<Summary, cloak_core::Error>, String) {
    let policy = Policy::parse(policy).unwrap();
    let mut output = Vec::new();
    let result = transform(Cursor::new(source), &mut output, &policy, &key(), format);
    (result, String::from_utf8(output).unwrap())
}

fn run(source: &str) -> (Result<Summary, cloak_core::Error>, String) {
    run_with(MINIMAL, source, InputFormat::Copy)
}

/// Rows of one table in the output, split into fields.
fn block(sql: &str, table: &str) -> Vec<Vec<String>> {
    let header = format!("COPY \"public\".\"{table}\"");
    sql.split(&header)
        .nth(1)
        .unwrap()
        .lines()
        .skip(1)
        .take_while(|line| *line != "\\.")
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

fn source_block(sql: &str, table: &str) -> Vec<Vec<String>> {
    let header = format!("COPY public.{table} (");
    sql.split(&header)
        .nth(1)
        .unwrap()
        .lines()
        .skip(1)
        .take_while(|line| *line != "\\.")
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

#[test]
fn masks_values_and_keeps_foreign_keys_matching() {
    let (result, sql) = run(FIXTURE);
    let summary = result.unwrap();
    assert_eq!((summary.tables, summary.rows), (2, 5));
    assert!(sql.starts_with("BEGIN;\nCOPY \"public\".\"suppliers\""));
    assert!(sql.ends_with("\nCOMMIT;\n"));
    assert!(!sql.contains("Delta Endüstri") && !sql.contains("SUP-001"));
    let suppliers = block(&sql, "suppliers");
    let orders = block(&sql, "purchase_orders");
    assert!(suppliers[0][0].starts_with("SUP-"));
    assert_eq!(orders[0][1], suppliers[0][0]);
    assert_eq!(orders[1][1], suppliers[0][0]);
    assert_eq!(orders[2][1], suppliers[1][0]);
    assert_eq!(summary.output_bytes, sql.len() as u64);
    assert_eq!(
        summary.output_blake3,
        blake3::hash(sql.as_bytes()).to_hex().to_string()
    );
}

#[test]
fn refuses_schema_drift_without_emitting_commit() {
    let changed = FIXTURE.replace(
        "po_no, supplier_code, total_amount",
        "po_no, supplier_code, total_amount, discount",
    );
    let (result, sql) = run(&changed);
    assert!(result.unwrap_err().to_string().contains("columns differ"));
    assert!(!sql.ends_with("COMMIT;\n"));
}

#[test]
fn rejects_unsupported_statements_truncation_and_bad_rows() {
    let bad_sources = [
        format!("SET search_path = public;\n{FIXTURE}"),
        FIXTURE.trim_end().to_owned(),
        FIXTURE.replace("3\tSUP-002\t15000.00", "3\tSUP-002\t15000.00\textra"),
        FIXTURE.replace("1250.00", "12\\x50"),
        FIXTURE.replace("1250.00", "on iki bin"),
        FIXTURE
            .split("COPY public.purchase_orders")
            .next()
            .unwrap()
            .to_owned(),
        FIXTURE.replace("Delta Endüstri A.Ş.", &"a".repeat(1024 * 1024)),
    ];
    for source in &bad_sources {
        let (result, sql) = run(source);
        assert!(result.is_err(), "{}", &source[..60.min(source.len())]);
        assert!(!sql.ends_with("COMMIT;\n"));
    }
}

#[test]
fn rejected_rows_are_not_half_written() {
    let (result, sql) = run(&FIXTURE.replace("980.50", "yok"));
    assert!(result.unwrap_err().to_string().contains("not a number"));
    assert!(!sql.lines().any(|line| line.starts_with("2\t")));
}

#[test]
fn supply_chain_dump_keeps_margins_lead_times_and_keys() {
    let (result, sql) = run_with(TEDARIK_POLICY, TEDARIK_DUMP, InputFormat::PgDump);
    let summary = result.unwrap();
    assert_eq!(summary.tables, 5);
    assert!(sql.contains("CREATE TABLE public.contracts"));
    // `default` columns are left out of the load.
    assert!(sql.contains("COPY \"public\".\"contracts\" (\"contract_no\", \"supplier_code\", \"start_date\", \"end_date\", \"annual_value\", \"terms\") FROM stdin;"));

    let (src_products, products) = (
        source_block(TEDARIK_DUMP, "products"),
        block(&sql, "products"),
    );
    for (s, o) in src_products.iter().zip(&products) {
        assert!(o[0].starts_with("PRD-") && o[0] != s[0]);
        let ratio =
            |row: &Vec<String>| row[4].parse::<f64>().unwrap() / row[3].parse::<f64>().unwrap();
        assert!(
            (ratio(s) - ratio(o)).abs() < 0.002,
            "margin changed: {s:?} -> {o:?}"
        );
        assert_ne!(s[3], o[3]);
    }

    let (src_orders, orders) = (
        source_block(TEDARIK_DUMP, "purchase_orders"),
        block(&sql, "purchase_orders"),
    );
    let days = |d: &str| {
        let p: Vec<i64> = d.split('-').map(|x| x.parse().unwrap()).collect();
        p[0] * 372 + p[1] * 31 + p[2]
    };
    let lead = |row: &Vec<String>| days(&row[3]) - days(&row[2]);
    let mut changed_dates = 0;
    for (s, o) in src_orders.iter().zip(&orders) {
        // Same-month arithmetic is exact; across months it is close.
        assert!((lead(s) - lead(o)).abs() <= 3, "{s:?} -> {o:?}");
        changed_dates += usize::from(s[2] != o[2]);
    }
    assert!(changed_dates > orders.len() / 2);

    // Every foreign key in the output points at an existing parent.
    let suppliers: Vec<String> = block(&sql, "suppliers")
        .into_iter()
        .map(|r| r[0].clone())
        .collect();
    let pos: Vec<String> = orders.iter().map(|r| r[0].clone()).collect();
    assert!(orders.iter().all(|o| suppliers.contains(&o[1])));
    assert!(
        block(&sql, "purchase_order_lines")
            .iter()
            .all(|l| pos.contains(&l[0]))
    );
    // And primary keys stay unique.
    let unique =
        |v: &Vec<String>| v.iter().collect::<std::collections::BTreeSet<_>>().len() == v.len();
    assert!(unique(&suppliers) && unique(&pos));
}

#[test]
fn ephemeral_keys_differ_between_runs() {
    let policy = Policy::parse(MINIMAL).unwrap();
    let mut first = Vec::new();
    let mut second = Vec::new();
    for out in [&mut first, &mut second] {
        let root = RootKey::ephemeral().unwrap();
        transform(Cursor::new(FIXTURE), out, &policy, &root, InputFormat::Copy).unwrap();
    }
    assert_ne!(first, second);
}

fn stores(rows: usize) -> String {
    let mut source =
        String::from("COPY public.stores (store_id, region, size_class, revenue) FROM stdin;\n");
    for i in 0..rows {
        // 3 regions x 4 size classes, plus 3 stores alone in their region.
        let (region, size) = if i < 3 {
            ("Ada", format!("S{i}"))
        } else {
            (
                ["Marmara", "Ege", "İç Anadolu"][i % 3],
                format!("M{}", i % 4),
            )
        };
        source.push_str(&format!("{i}\t{region}\t{size}\t{}.00\n", 1000 + i));
    }
    source + "\\.\n"
}

const STORES: &str = "version: 1\ntables:\n  public.stores:\n    store_id: {action: keep}\n    region: {action: keep}\n    size_class: {action: keep}\n    revenue: {action: noise, domain: r, min_pct: -5, max_pct: 5}\n";

fn risk_run(
    policy: &str,
    source: &str,
    gate: Option<Severity>,
) -> (
    Result<Summary, cloak_core::Error>,
    cloak_core::RiskReport,
    String,
) {
    let policy = Policy::parse(policy.as_bytes()).unwrap();
    let root = key();
    let mut risk = RiskAnalyzer::new(&root, &policy);
    let mut out = Vec::new();
    let result = transform_with(
        Cursor::new(source),
        &mut out,
        &policy,
        &root,
        Options {
            risk: Some(&mut risk),
            risk_gate: gate,
            ..Default::default()
        },
    );
    (result, risk.report(), String::from_utf8(out).unwrap())
}

#[test]
fn risk_flags_kept_unique_ids_and_small_groups() {
    let (_, report, _) = risk_run(STORES, &stores(200), None);
    let table = &report.tables[0];
    assert_eq!(table.quasi_identifiers, ["region", "size_class"]);
    let id = table
        .columns
        .iter()
        .find(|c| c.column == "store_id")
        .unwrap();
    assert!(id.linkage_key && id.distinct == 200);
    assert!(table.columns.iter().all(|c| c.column != "revenue"));
    assert_eq!(
        (table.k_min, table.unique_records, table.records_below_k),
        (Some(1), Some(3), Some(3))
    );
    let codes: BTreeMap<_, _> = report
        .findings
        .iter()
        .map(|f| (f.code, f.severity))
        .collect();
    assert_eq!(codes.get("linkage_key"), Some(&"high"));
    assert_eq!(codes.get("below_k"), Some(&"medium"));
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("Ada") && !json.contains("Marmara"));
}

#[test]
fn risk_gate_withholds_commit() {
    let (result, _, out) = risk_run(STORES, &stores(200), Some(Severity::High));
    assert!(result.is_err() && !out.contains("COMMIT"));
    let masked = STORES.replace(
        "store_id: {action: keep}",
        "store_id: {action: token, domain: store}",
    );
    let (result, _, out) = risk_run(&masked, &stores(200), Some(Severity::High));
    assert!(result.is_ok() && out.ends_with("COMMIT;\n"));
}

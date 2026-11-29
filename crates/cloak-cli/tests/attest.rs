use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cloak-cli-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cloak_env(args: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cloak"))
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.unwrap_or_default())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn cloak(args: &[&str], stdin: Option<&[u8]>) -> Output {
    cloak_env(args, stdin, &[])
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn dump() -> Vec<u8> {
    std::fs::read(example("tedarik/source.sql")).unwrap()
}

#[test]
fn signed_pg_dump_run_verifies_and_detects_tampering() {
    let dir = scratch("attest");
    let prefix = dir.join("company");
    assert!(
        cloak(&["keygen", "--out", s(&prefix)], None)
            .status
            .success()
    );
    let (key, public) = (dir.join("company.key"), dir.join("company.pub"));
    assert!(
        !cloak(&["keygen", "--out", s(&prefix)], None)
            .status
            .success()
    );

    let report = dir.join("audit.json");
    let out = cloak(
        &[
            "stream",
            "--format",
            "pg-dump",
            "--policy",
            s(&example("tedarik/cloak.yaml")),
            "--catalog",
            s(&example("tedarik/catalog.json")),
            "--audit-out",
            s(&report),
            "--signing-key",
            s(&key),
        ],
        Some(&dump()),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sql = String::from_utf8(out.stdout).unwrap();
    assert!(sql.ends_with("COMMIT;\n"));
    assert!(!sql.contains("Delta Endüstri"));

    let text = std::fs::read_to_string(&report).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["payload"]["totals"]["rows"], 907);
    assert_eq!(json["payload"]["run"]["key_mode"], "ephemeral");
    assert_eq!(
        json["payload"]["output"]["blake3"],
        blake3::hash(sql.as_bytes()).to_hex().as_str()
    );
    assert!(
        json["payload"]["risk"]["findings"]
            .as_array()
            .is_some_and(|f| !f.is_empty())
    );
    assert!(!text.contains("Delta Endüstri") && !text.contains("Ankara"));

    let verify = |pubkey: Option<&Path>, report: &Path| {
        let mut args = vec!["verify", "--report", s(report)];
        if let Some(p) = pubkey {
            args.extend(["--pubkey", s(p)]);
        }
        cloak(&args, None).status.success()
    };
    assert!(verify(Some(&public), &report));
    assert!(verify(None, &report));
    let tampered = dir.join("tampered.json");
    std::fs::write(&tampered, text.replace("\"rows\": 907", "\"rows\": 906")).unwrap();
    assert!(!verify(Some(&public), &tampered));
    let other = dir.join("other");
    assert!(
        cloak(&["keygen", "--out", s(&other)], None)
            .status
            .success()
    );
    assert!(!verify(Some(&dir.join("other.pub")), &report));
}

#[test]
fn failed_runs_leave_no_attestation_and_supplied_keys_repeat() {
    let dir = scratch("failed");
    let report = dir.join("audit.json");
    let policy = example("tedarik/cloak.yaml");
    let truncated = b"COPY public.suppliers (supplier_code, company_name, city, segment, risk_score, created_at) FROM stdin;\n";
    let out = cloak(
        &[
            "stream",
            "--format",
            "pg-dump",
            "--policy",
            s(&policy),
            "--audit-out",
            s(&report),
        ],
        Some(truncated),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!report.exists());

    let key = "11".repeat(32);
    let run = || {
        cloak_env(
            &[
                "stream",
                "--format",
                "pg-dump",
                "--policy",
                s(&policy),
                "--key-env",
                "CLOAK_TEST_KEY",
            ],
            Some(&dump()),
            &[("CLOAK_TEST_KEY", &key)],
        )
        .stdout
    };
    assert_eq!(run(), run());
}

#[test]
fn discover_drafts_a_policy_that_plans_cleanly() {
    let catalog = example("tedarik/catalog.json");
    let out = cloak(&["discover", "--catalog", s(&catalog)], None);
    assert!(out.status.success());
    let dir = scratch("discover");
    let draft = dir.join("draft.yaml");
    std::fs::write(&draft, &out.stdout).unwrap();
    let yaml = String::from_utf8(out.stdout).unwrap();
    for expected in [
        "unit_cost: { action: noise",
        "company_name: { action: fake, kind: company_name",
        "supplier_code: { action: scramble, domain: supplier_code, only: digits",
        "order_date: { action: date_shift",
        "notes: { action: fake, kind: text",
        "loaded_at: { action: keep",
    ] {
        assert!(yaml.contains(expected), "{expected} missing from\n{yaml}");
    }
    let plan = cloak(
        &["plan", "--policy", s(&draft), "--catalog", s(&catalog)],
        None,
    );
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stdout)
    );
}

#[test]
fn risk_command_and_gate() {
    let policy = example("tedarik/cloak.yaml");
    let report = cloak(
        &["risk", "--format", "pg-dump", "--policy", s(&policy)],
        Some(&dump()),
    );
    assert!(report.status.success());
    let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let suppliers = json["tables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["table"] == "public.suppliers")
        .unwrap();
    assert_eq!(suppliers["quasi_identifier_source"], "policy");
    assert!(
        json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "linkage_key" && f["column"] == "product_name")
    );
    assert!(!String::from_utf8_lossy(&report.stdout).contains("Ankara"));
    let failing = cloak(
        &[
            "risk",
            "--format",
            "pg-dump",
            "--policy",
            s(&policy),
            "--fail-on",
            "high",
        ],
        Some(&dump()),
    );
    assert_eq!(failing.status.code(), Some(1));

    let dir = scratch("gate");
    let (risk_out, audit) = (dir.join("risk.json"), dir.join("audit.json"));
    let gated = cloak(
        &[
            "stream",
            "--format",
            "pg-dump",
            "--policy",
            s(&policy),
            "--risk-gate",
            "high",
            "--risk-out",
            s(&risk_out),
            "--audit-out",
            s(&audit),
        ],
        Some(&dump()),
    );
    assert_eq!(gated.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&gated.stdout).contains("COMMIT"));
    assert!(String::from_utf8_lossy(&gated.stderr).contains("COMMIT withheld"));
    assert!(risk_out.exists());
    assert!(!audit.exists());
}

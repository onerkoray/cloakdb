use std::path::Path;
use std::process::Command;

fn file(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/minimal")
        .join(name)
}

#[test]
fn plan_is_machine_readable_and_stream_preflight_blocks_before_output() {
    let catalog = file("catalog.json");
    let ready = Command::new(env!("CARGO_BIN_EXE_cloak"))
        .args(["plan", "--policy"])
        .arg(file("cloak.yaml"))
        .arg("--catalog")
        .arg(&catalog)
        .output()
        .unwrap();
    assert!(
        ready.status.success(),
        "{}",
        String::from_utf8_lossy(&ready.stdout)
    );
    assert_eq!(
        String::from_utf8(ready.stdout).unwrap(),
        "version: 1\ntables: 2\ncolumns: 5\nissues: []\n"
    );

    for mode in ["plan", "stream"] {
        let blocked = Command::new(env!("CARGO_BIN_EXE_cloak"))
            .args([mode, "--policy"])
            .arg(file("blocked.yaml"))
            .arg("--catalog")
            .arg(&catalog)
            .output()
            .unwrap();
        assert_eq!(blocked.status.code(), Some(1));
        if mode == "plan" {
            let report = String::from_utf8(blocked.stdout).unwrap();
            for code in [
                "foreign_key_rule_mismatch",
                "null_on_required_column",
                "uncovered_column",
                "date_rule_on_non_date_column",
            ] {
                assert!(report.contains(code), "{code} missing from\n{report}");
            }
        } else {
            assert!(blocked.stdout.is_empty());
        }
    }
}

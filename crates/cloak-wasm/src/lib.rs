//! The CloakDB engine behind a single JSON request/response function, so the
//! browser Studio runs the *same* parser, planner, transformer, risk analyser
//! and signature verifier as the CLI. Nothing here performs I/O: data handed
//! to the Studio never leaves the page.
//!
//! Request:  `{"op": "<name>", ...arguments}`
//! Response: `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`

mod abi;

use cloak_core::{InputFormat, Options, RiskAnalyzer};
use cloak_crypto::RootKey;
use cloak_crypto::audit::{self, Attestation, Trust};
use cloak_policy::{Catalog, Policy, RiskSettings, Rule};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Largest preview input accepted, to keep the page responsive.
const MAX_PREVIEW_BYTES: usize = 32 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Version,
    Samples,
    Validate {
        policy: String,
    },
    Plan {
        policy: String,
        catalog: String,
    },
    Discover {
        catalog: String,
    },
    /// Policy YAML to structured rules for editors.
    Parse {
        policy: String,
    },
    /// Structured rules back to validated policy YAML.
    Render {
        tables: BTreeMap<String, BTreeMap<String, Rule>>,
        #[serde(default)]
        risk: Option<RiskSettings>,
    },
    /// Column metadata for editors (nullability, capacity, foreign keys).
    Catalog {
        catalog: String,
    },
    Preview {
        policy: String,
        input: String,
        #[serde(default)]
        pg_dump: bool,
        /// 64 hex chars of fresh randomness for an ephemeral run key.
        entropy: Option<String>,
        /// 64 hex chars of a fixed key, to reproduce a run.
        key: Option<String>,
    },
    Verify {
        report: String,
        pubkey: Option<String>,
    },
}

fn policy(text: &str) -> Result<Policy, String> {
    Policy::parse(text.as_bytes()).map_err(|e| e.to_string())
}

fn catalog(text: &str) -> Result<Catalog, String> {
    Catalog::parse(text.as_bytes()).map_err(|e| e.to_string())
}

fn hex32(text: &str, what: &str) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut out)
        .map_err(|_| format!("{what} must be 64 hex characters"))?;
    Ok(out)
}

fn handle(request: Request) -> Result<Value, String> {
    Ok(match request {
        Request::Version => json!({ "version": env!("CARGO_PKG_VERSION") }),
        Request::Samples => json!({
            "policy": include_str!("../../../examples/tedarik/cloak.yaml"),
            "catalog": include_str!("../../../examples/tedarik/catalog.json"),
            "input": include_str!("../../../examples/tedarik/source.sql"),
        }),
        Request::Validate { policy: text } => {
            let policy = policy(&text)?;
            let columns: usize = policy.tables().values().map(|t| t.len()).sum();
            let rules: serde_json::Map<String, Value> = policy
                .tables()
                .iter()
                .map(|(table, cols)| {
                    let labels: serde_json::Map<String, Value> = cols
                        .iter()
                        .map(|(c, r)| (c.clone(), Value::String(r.label())))
                        .collect();
                    (table.clone(), Value::Object(labels))
                })
                .collect();
            json!({
                "tables": policy.tables().len(),
                "columns": columns,
                "rules": rules,
                "risk_k": policy.risk().map(|r| r.k),
            })
        }
        Request::Plan {
            policy: p,
            catalog: c,
        } => {
            let report = catalog(&c)?.plan(&policy(&p)?);
            json!({
                "ready": report.is_ready(),
                "report": serde_json::to_value(&report).map_err(|e| e.to_string())?,
            })
        }
        Request::Discover { catalog: c } => json!({ "policy": catalog(&c)?.discover() }),
        Request::Parse { policy: text } => {
            let policy = policy(&text)?;
            json!({ "tables": policy.tables(), "risk": policy.risk() })
        }
        Request::Render { tables, risk } => {
            json!({ "policy": Policy::render(&tables, risk.as_ref()).map_err(|e| e.to_string())? })
        }
        Request::Catalog { catalog: c } => {
            // Validate first, then return the document as JSON for the editor.
            catalog(&c)?;
            serde_json::from_str::<Value>(&c).map_err(|_| "catalog must be JSON".to_owned())?
        }
        Request::Preview {
            policy: p,
            input,
            pg_dump,
            entropy,
            key,
        } => {
            if input.len() > MAX_PREVIEW_BYTES {
                return Err("preview input is larger than 32 MiB".into());
            }
            let policy = policy(&p)?;
            let root = match (key, entropy) {
                (Some(key), _) => RootKey::from_hex(&key).map_err(|e| e.to_string())?,
                (None, Some(entropy)) => {
                    RootKey::ephemeral_from_entropy(hex32(&entropy, "entropy")?)
                }
                (None, None) => return Err("preview needs entropy or a key".into()),
            };
            let mut analyzer = RiskAnalyzer::new(&root, &policy);
            let mut output = Vec::new();
            let options = Options {
                format: if pg_dump {
                    InputFormat::PgDump
                } else {
                    InputFormat::Copy
                },
                risk: Some(&mut analyzer),
                risk_gate: None,
            };
            let result =
                cloak_core::transform_with(input.as_bytes(), &mut output, &policy, &root, options);
            let risk = serde_json::to_value(analyzer.report()).map_err(|e| e.to_string())?;
            let output = String::from_utf8_lossy(&output).into_owned();
            match result {
                Ok(summary) => json!({
                    "committed": true,
                    "output": output,
                    "summary": {
                        "tables": summary.tables,
                        "rows": summary.rows,
                        "passthrough_lines": summary.passthrough_lines,
                        "output_bytes": summary.output_bytes,
                        "output_blake3": summary.output_blake3,
                        "columns": summary.columns.iter().map(|c| json!({
                            "table": c.table, "column": c.column, "rule": c.rule,
                            "transformed": c.transformed, "nulls": c.nulls, "invalid": c.invalid,
                        })).collect::<Vec<_>>(),
                    },
                    "risk": risk,
                }),
                // A rejected stream is a normal preview outcome, not a call error.
                Err(error) => json!({
                    "committed": false,
                    "error": error.to_string(),
                    "output": output,
                    "risk": risk,
                }),
            }
        }
        Request::Verify { report, pubkey } => {
            let attestation: Attestation = serde_json::from_str(&report)
                .map_err(|_| "not a CloakDB attestation".to_owned())?;
            let trust =
                audit::verify(&attestation, pubkey.as_deref()).map_err(|e| e.to_string())?;
            json!({
                "trust": match trust { Trust::Trusted => "trusted", Trust::SelfSigned => "self_signed" },
                "payload": attestation.payload,
            })
        }
    })
}

/// Entry point shared by the wasm export and native tests.
pub fn call(request: &[u8]) -> Vec<u8> {
    let response = serde_json::from_slice::<Request>(request)
        .map_err(|e| format!("bad request: {e}"))
        .and_then(handle);
    let value = match response {
        Ok(result) => json!({ "ok": true, "result": result }),
        Err(error) => json!({ "ok": false, "error": error }),
    };
    serde_json::to_vec(&value).expect("JSON values serialise")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(request: Value) -> Value {
        serde_json::from_slice(&call(request.to_string().as_bytes())).unwrap()
    }

    #[test]
    fn samples_round_trip_through_every_operation() {
        let samples = ask(json!({"op": "samples"}))["result"].clone();
        let (p, c, i) = (&samples["policy"], &samples["catalog"], &samples["input"]);
        assert_eq!(
            ask(json!({"op": "validate", "policy": p}))["result"]["tables"],
            5
        );
        assert_eq!(
            ask(json!({"op": "plan", "policy": p, "catalog": c}))["result"]["ready"],
            true
        );
        let draft = ask(json!({"op": "discover", "catalog": c}))["result"]["policy"].clone();
        assert!(draft.as_str().unwrap().contains("action: noise"));
        let preview = ask(json!({
            "op": "preview", "policy": p, "input": i, "pg_dump": true, "entropy": "ab".repeat(32)
        }))["result"]
            .clone();
        assert_eq!(preview["committed"], true);
        assert_eq!(preview["summary"]["rows"], 907);
        assert!(
            !preview["output"]
                .as_str()
                .unwrap()
                .contains("Delta Endüstri")
        );
        let parsed = ask(json!({"op": "parse", "policy": p}))["result"].clone();
        assert_eq!(
            parsed["tables"]["public.products"]["unit_cost"]["key"],
            "sku"
        );
        let rendered = ask(
            json!({"op": "render", "tables": parsed["tables"], "risk": parsed["risk"]}),
        )["result"]["policy"]
            .clone();
        let reparsed = ask(json!({"op": "parse", "policy": rendered}))["result"].clone();
        assert_eq!(reparsed, parsed);
        let bad = ask(
            json!({"op": "render", "tables": {"public.t": {"c": {"action": "digits", "domain": "d", "tail_digits": 2}}}}),
        );
        assert_eq!(bad["ok"], false);
    }

    #[test]
    fn errors_are_responses_not_panics() {
        let bad = ask(json!({"op": "validate", "policy": "version: 2"}));
        assert_eq!(bad["ok"], false);
        assert_eq!(ask(json!({"op": "nope"}))["ok"], false);
        let rejected = ask(json!({
            "op": "preview",
            "policy": "version: 1\ntables:\n  public.t:\n    c: {action: keep}\n",
            "input": "SELECT 1;\n",
            "entropy": "00".repeat(32)
        }));
        assert_eq!(rejected["ok"], true);
        assert_eq!(rejected["result"]["committed"], false);
        assert!(call(b"not json").starts_with(b"{\"error\""));
    }

    #[test]
    fn fixed_key_reproduces_and_verify_checks_signatures() {
        let samples = ask(json!({"op": "samples"}))["result"].clone();
        let run = || {
            ask(
                json!({"op": "preview", "policy": samples["policy"], "input": samples["input"],
                       "pg_dump": true, "key": "11".repeat(32)}),
            )["result"]["output"]
                .clone()
        };
        assert_eq!(run(), run());
        let signer = cloak_crypto::audit::AuditSigner::from_hex(&"22".repeat(32)).unwrap();
        let report =
            serde_json::to_string(&audit::attest(json!({"rows": 1}), Some(&signer))).unwrap();
        let ok = ask(json!({"op": "verify", "report": report, "pubkey": signer.public_hex()}));
        assert_eq!(ok["result"]["trust"], "trusted");
        let tampered = report.replace("\"rows\":1", "\"rows\":2");
        assert_eq!(
            ask(json!({"op": "verify", "report": tampered}))["ok"],
            false
        );
    }
}

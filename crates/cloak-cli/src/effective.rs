use cloak_core::risk::selects_quasi_identifier;
use cloak_policy::{Policy, Rule};
use serde_json::{Map, Value, json};

fn setting(value: Value, explicit: bool) -> Value {
    json!({"origin": if explicit { "explicit" } else { "default" }, "value": value})
}

pub fn snapshot(bytes: &[u8]) -> Result<Value, &'static str> {
    // Policy diagnostics can contain user-supplied values. The export command
    // avoids putting those diagnostic details into CI logs.
    let (policy, origins) = Policy::parse_effective(bytes).map_err(|_| "invalid policy")?;
    let risk = policy.risk().cloned().unwrap_or_default();
    let mut settings = Map::new();
    settings.insert(
        "risk.enabled_by_policy".into(),
        setting(json!(policy.risk().is_some()), policy.risk().is_some()),
    );
    settings.insert(
        "risk.k".into(),
        setting(json!(risk.k), origins.risk_k_explicit),
    );

    let mut rules = Vec::new();
    for (table, columns) in policy.tables() {
        let explicit = risk.quasi_identifiers.get(table);
        let quasi: Vec<_> = columns
            .iter()
            .filter(|(name, rule)| {
                **rule != Rule::Default
                    && selects_quasi_identifier(explicit.map(Vec::as_slice), name, rule)
            })
            .map(|(name, _)| name)
            .collect();
        settings.insert(
            format!("risk.quasi_identifiers.{table}"),
            setting(json!(quasi), explicit.is_some()),
        );
        for (column, rule) in columns {
            let id = format!("{table}.{column}");
            let Value::Object(mut effect) =
                serde_json::to_value(rule).map_err(|_| "cannot encode policy rule")?
            else {
                return Err("invalid policy rule serialization");
            };
            if let Some(value) = effect.remove("on_invalid") {
                let explicit = origins
                    .on_invalid_explicit
                    .contains(&(table.clone(), column.clone()));
                settings.insert(format!("column.{id}.on_invalid"), setting(value, explicit));
            }
            rules.push(json!({"id": id, "priority": 0, "effect": effect}));
        }
    }
    Ok(json!({
        "version": 1,
        "adapter": "cloakdb",
        "rule_order": "independent",
        "settings": settings,
        "rules": rules,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_parsed_defaults_and_explicit_overrides() {
        let inherited = b"version: 1\ntables:\n  public.t:\n    region: {action: keep}\n    amount: {action: round, step: '10'}\nrisk:\n  quasi_identifiers: {public.t: [region]}\n";
        let explicit = b"version: 1\ntables:\n  public.t:\n    region: {action: keep}\n    amount: {action: round, step: '10', on_invalid: set_null}\nrisk: {k: 7}\n";
        let defaults = snapshot(inherited).unwrap();
        let overridden = snapshot(explicit).unwrap();
        assert_eq!(defaults["settings"]["risk.k"], setting(json!(5), false));
        assert_eq!(overridden["settings"]["risk.k"], setting(json!(7), true));
        assert_eq!(
            defaults["settings"]["column.public.t.amount.on_invalid"],
            setting(json!("reject"), false)
        );
        assert_eq!(
            overridden["settings"]["column.public.t.amount.on_invalid"],
            setting(json!("set_null"), true)
        );
        assert_eq!(
            defaults["settings"]["risk.quasi_identifiers.public.t"],
            setting(json!(["region"]), true)
        );
        assert_eq!(
            overridden["settings"]["risk.quasi_identifiers.public.t"],
            setting(json!(["region"]), false)
        );
    }
}

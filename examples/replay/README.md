# Replay a CloakDB policy across versions

`cloak effective-policy --policy policy.yaml` writes a versioned Config
Replay snapshot. It uses the policy parsed by CloakDB, including
`risk.k`, selected quasi-identifier columns, and invalid-value fallbacks.
Each column rule is independent. CLI flags, database state and runtime
credentials are outside the policy snapshot. Policy constants can contain
sensitive values. Keep raw exports private and review report redaction
before using a production policy.

For this synthetic CI gate, provide two local CloakDB executables with export
support and a Config Replay executable. The output folder must exist.

```sh
CLOAK_BASELINE=/path/to/old/cloak \
CLOAK_TARGET=/path/to/new/cloak \
CONFIG_REPLAY=/path/to/config-replay \
bash examples/replay/check.sh /path/to/reports
```

The gate returns 1 for behavioral differences, 0 for matching snapshots,
and 2 for export or comparison setup errors.
For a regression exercise, compile a disposable copy of CloakDB with
`default_k()` returning 6 instead of 5. With `people.copy`, the five
synthetic rows form one equivalence class. `cloak risk` should report
zero rows below the threshold at 5 and five at 6. The production default
remains 5.

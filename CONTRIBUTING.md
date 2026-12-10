# Contributing to CloakDB

Thank you for helping. CloakDB moves data that must not leak, so every
change is judged first by one question: can a source value now reach the
output under a rule that should have changed it?

## Before you start

- **Never use real data** in an issue, a test, a fixture or a screenshot.
  The `examples/tedarik` database is synthetic; build reproductions from it
  or from `CREATE TABLE` + `INSERT` statements with invented values.
- **Security findings go private**: see [SECURITY.md](SECURITY.md), not an
  issue.
- For a new transformer, engine or connection option, open an issue first
  describing the behaviour and how it keeps keys unique and joins intact.

## Building and testing

```sh
cargo fmt --all
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo studio --locked && node --test ui/engine.test.mjs     # the browser engine
docker compose -p cloakdb -f examples/compose.yml run --rm --build e2e   # PostgreSQL end to end
```

The minimum supported Rust version is 1.89 (`rust-version` in
`Cargo.toml`); CI builds with it. MySQL, MariaDB, SQL Server and TLS have
their own end-to-end jobs in `.github/workflows/ci.yml`.

## What a change needs

- A test that fails without it: a unit test, a golden vector (FF1 has the
  NIST one), or an end-to-end run.
- For masking behaviour: a test that the masked output contains none of the
  source values it replaced, and that scrambled keys stay unique.
- `ARCHITECTURE.md` updated if a contract between crates changed;
  `schemas/cloak-policy.schema.json` if the policy format changed.
- A line in `CHANGELOG.md` under *Unreleased*.
- The Studio page (`ui/`) follows the korayoner.dev site kit: run
  `node scripts/kit/kit.mjs check ui`; never edit the stamped regions by hand.

## Licence

By contributing you agree that your contribution is licensed under
Apache-2.0, like the rest of the project.

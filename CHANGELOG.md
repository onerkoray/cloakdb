# Changelog

## Unreleased

- Parse policies and catalogs and serialize reports with `yaml_serde`. Retain
  `serde_yaml_ng` for the public error type of `Report::to_yaml`.

## 0.8.2 — 2026-12-12

- Stable tags publish the CLI and its embedded server as one crate using
  Trusted Publishing. Installation from crates.io is verified before the
  English and Turkish installation instructions are updated.
- Binary archives and the crate include installation instructions for
  their own version. No changes to masking or encrypted storage.

## 0.8.1 — 2026-12-12

CloakDB 0.8.1 updates AES, AES-GCM, Argon2, FF1, SHA-2 and OS randomness dependencies. Regression tests cover encrypted connections, signing keys, password hashes and deterministic masks produced by 0.8.0.

- Updated the server interface to match Studio, with English and Turkish navigation.
- Updated the release workflow to use actions/download-artifact v8.

## 0.8.0 — 2026-12-10

### Security

- Dependencies updated past every open RustSec advisory (`cargo audit`):
  tiberius 0.13 (SQL Server; drops rustls 0.21 and rustls-webpki 0.101,
  RUSTSEC-2026-0346, -0349, -0098, -0099, -0104, -0382), rusqlite 0.43
  (bundled SQLite, RUSTSEC-2026-0459), ed25519-dalek 3 (curve25519-dalek 5,
  RUSTSEC-2026-0620), serde_json 1.0.157 (RUSTSEC-2026-0649, -0650,
  -0659), ctutils 0.4.9 (RUSTSEC-2026-0385). Signatures and FF1 output are
  unchanged; every test and the NIST FF1 vector pass.

### Added

- `CITATION.cff`, `CONTRIBUTING.md`, issue and pull-request templates,
  Dependabot for Cargo and Actions.
- Release packages: a `v*` tag builds `cloak` for Linux x86-64, macOS
  (arm64, x86-64) and Windows, checks the tag against the crate version,
  runs the arm64 build on Apple Silicon and attaches archives with SHA-256
  sums to the release (`binaries.yml`).
- `software.yml` archives each release on Zenodo once the repository has a
  `ZENODO_TOKEN` secret.

### Changed

- Minimum Rust version 1.89 (rusqlite 0.43 needs it).
- The page follows the korayoner.dev site kit (scripts/kit/): one head with canonical address, theme colours, a favicon set (SVG, ICO, 96 px PNG, touch icon) and a social card (og.png); the family logo tile; a footer with the licence, the source and the other projects. CI checks that the page still matches the kit.

## 0.7.0 — 2026-11-29

### Added
- **WebAssembly plugins** (`action: plugin`, wasmi interpreter): import-free
  modules, per-value fuel and 32 MiB memory limits, SHA-256 pinning, per-run
  per-domain keys; `cloak plugin add|list`, `stream --plugin-dir`, server
  loading from `data/plugins`, plugins listed among the transformers.
  `examples/plugins/digit_shift.wat`.

### Changed
- FF1 uses `u128` arithmetic when both halves fit; identical output,
  about 2.8× faster on 12-digit values (`pg_dump | cloak | psql`, 161,877
  rows: 1.6 s → 1.0 s).
- Reading and transforming a table overlap with writing it, for every engine.
- SQL Server loads 5,000 rows per statement through `OPENJSON`
  (41,155 rows: 11.8 s → 1.6 s); requires SQL Server 2016 or later.
- Minimum Rust version 1.88.
- The Studio speaks English and Turkish (browser language, remembered
  switch), keeps plugin rules intact, explains that the browser preview cannot
  run them, and offers `decimals` for noise. Deployed at
  [cloakdb.korayoner.dev](https://cloakdb.korayoner.dev/).

### Fixed
- The job editor printed `null` under the title when approval was not required.

## 0.6.0

### Added
- **SQL Server** connections and jobs (tiberius, rustls): `sys` catalog with
  types, identity/computed columns and defaults, `SNAPSHOT` source reads
  (refused with instructions when the database does not allow them), text
  reads with ISO date styles, parameterised multi-row `INSERT`s, `DELETE`
  emptying, `sslmode` `require`/`verify-full`. `examples/tedarik/sqlserver/`
  and a CI job on SQL Server 2022 Developer.
- **Synthetic data from the schema**: generate jobs fill an empty
  destination: unique sequential primary keys, foreign keys drawn from the
  generated parents, composite keys de-duplicated, rule-guided values
  (`default`, `set_null`, `constant`, `categorical`, `fake`), type-based
  values otherwise. PostgreSQL, MySQL/MariaDB and SQL Server.
- **Masked preview** of up to 50 source rows of a table after a job's policy;
  for developers, approvers and admins; audited.
- Catalogs carry primary keys (all engines; optional for older catalogs).
- `examples/tedarik/seed.py` seeds MySQL and SQL Server from the PostgreSQL
  example.

## 0.5.0

### Added
- **Users and roles**: admin, developer, approver, viewer. Argon2id
  passwords, `HttpOnly; SameSite=Strict` session cookies (12 h, stored as
  digests), login throttling, one-time setup code for the first admin,
  `cloak user add|passwd`, a users page and a password page. Every API route
  is checked against one role table; unknown routes need admin.
- **Change approval** (four eyes): a setting makes jobs run only while their
  current version (source, destination, schema, policy, options) is
  approved; the approver sees a diff against the approved version and cannot
  approve their own change. Manual and scheduled runs are both gated.
- **MySQL and MariaDB** connections and jobs: catalog from
  `information_schema`, consistent snapshot reads over the text protocol,
  multi-row `INSERT` writes in one transaction, `DELETE`-based emptying,
  `sslmode` `require`/`verify-full` with pasted CA or `sslrootcert`.
  `examples/tedarik/mysql/` (schema, seeder, e2e) and CI jobs for MySQL 8.4
  and MariaDB 11.4.
- Audit entries carry the acting user; cross-origin writes are refused.

### Changed
- `CLOAK_SERVER_TOKEN` is now a service credential (the `api` user, admin
  role) instead of the only lock; listening beyond loopback no longer
  requires it because every request is authenticated.
- Catalog type checks recognise MySQL type names.

## 0.4.0

### Added
- **TLS to PostgreSQL** (rustls, no OpenSSL): libpq `sslmode` (`disable`,
  `prefer`, `require`, `verify-ca`, `verify-full`) and `sslrootcert`, plus a
  CA certificate pasted into the connection and sealed with its URL. The
  certificate is verified whenever TLS is used. Connection tests report the
  negotiated protocol; handshake errors explain what to change.
- **Destination checks** before anything is written: missing tables or
  columns, type and length mismatches, generated columns, `NOT NULL` columns
  without a default that nothing loads.
- **Schema-change detection**: the source schema of the last committed run is
  kept per job; plans and runs list what changed since (`Catalog::diff`).
  "Politikayı şemaya uyarla" merges draft rules for new columns.
- **Schedules**: five-field cron per job, `serve --utc-offset` (default
  `+03:00`), next-run preview, skipped runs audited.
- **Masking report**: signed-run summary as self-contained Turkish HTML,
  signature checked before rendering.
- `examples/tls/check.sh` and a CI job running it; e2e covers destination
  checks, drift, schedules and the report.

### Changed
- JSON Schema for policies (`schemas/cloak-policy.schema.json`) matches the
  current rule set.

## 0.3.0

Direction: a self-hosted test data platform following Neosync's model
(connections → jobs → runs), adapted for commercial data.

### Added
- `cloak serve`: Turkish web app with connections (sealed with AES-256-GCM),
  jobs, runs with live progress and logs, transformer catalogue and audit log.
- Database-to-database jobs on PostgreSQL: snapshot reads, parent-first
  loading in one destination transaction, subset filters that follow foreign
  keys, optional truncate, risk gate, Ed25519-signed results.
- Transformers: `default`, `constant`, `noise`, `round`, `date_shift`,
  `scramble` (bijective, `only: digits|letters`), `digits`, `categorical`,
  `fake: company_name | text`; `key:` for entity-consistent noise and shifts.
- Catalog export includes column types and defaults; plan checks numeric and
  date rules against types and requires `default` for generated columns.
- Synthetic supply-chain example (`examples/tedarik`) and an end-to-end test
  through the CLI and the server; `docker compose --profile app up` demo.

### Changed
- Engine exposes `TableTransformer` for row-level use by the server.
- Risk findings carry structured fields (rows, totals, distinct share,
  quasi-identifiers) so front ends can phrase them in their own language.

## 0.2.0

### Added
- **Studio**: browser workbench on the WebAssembly build of the engine (rule
  editor for every action, YAML editor, before/after preview, plan, risk,
  attestation verifier). Zero wasm imports, strict CSP, published to Pages.
- **Re-identification risk**: linkage-key detection and k-anonymity over the
  masked output (`cloak risk`, `stream --risk-out`, `stream --risk-gate`,
  `risk:` policy section); embedded in attestations.
- `cloak-wasm` crate and `cargo studio` alias.
- FF1 (AES-256) format-preserving permutation of digit strings with
  `on_invalid: reject | set_null | redact`.
- `fake` rule: deterministic synthetic values from embedded dictionaries.
- `stream --format pg-dump`: plain `pg_dump` scripts pass through with every
  COPY block transformed; unrecognised COPY headers stop the run.
- Signed attestations: `stream --audit-out --signing-key`, `keygen`, `verify`.
- `stream --key-env` for operator-supplied, repeatable keys.
- `discover`: draft policy from catalog metadata.
- Catalog export now reports capacity for `char(n)`.
- `examples/kyc/e2e.sh`: real `pg_dump | cloak | psql` test with 100 k rows,
  constraint, check-digit, row-level leak and schema-drift assertions; runs
  through Docker Compose (`e2e` service) and in CI on PostgreSQL 16 and 17.
- `.gitattributes` forces LF for `.sql`/`.yaml` so Windows checkouts run in
  Linux containers.

### Changed
- Run keys are split per purpose and domain with BLAKE3 `derive_key`;
  token values differ from 0.1.0 (they were per-run anyway).
- Buffered stdin/stdout (256 KiB).
- Policy errors now name the table and column.
- Rows are assembled in a buffer before writing: a rejected field no longer
  leaves half a row in the output.
- Policy Studio's JavaScript model is gone; the Studio uses the Rust parser,
  planner and serializer through WebAssembly.

### Fixed
- `{action: keep, domain: x}` and similar extra options on option-less rules
  are rejected instead of silently ignored.

## 0.1.0
- Initial prototype: COPY-only stream, `keep`/`set_null`/`redact`/`token`,
  catalog preflight, Policy Studio.

# CloakDB

<!-- project-logo -->
<img src="brand/logo.svg" alt="CloakDB logo" width="72">

[![CI](https://github.com/onerkoray/cloakdb/actions/workflows/ci.yml/badge.svg)](https://github.com/onerkoray/cloakdb/actions/workflows/ci.yml)
[![cloakdb on crates.io](https://img.shields.io/crates/v/cloakdb)](https://crates.io/crates/cloakdb)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)
![PostgreSQL · MySQL · MariaDB · SQL Server](https://img.shields.io/badge/db-PostgreSQL%20%7C%20MySQL%20%7C%20MariaDB%20%7C%20SQL%20Server-336791)

[Cite v0.8.2](CITATION.cff) · [DOI 10.5281/zenodo.25832490](https://doi.org/10.5281/zenodo.25832490)

**Open-source test data platform for PostgreSQL, MySQL, MariaDB and SQL Server.**
CloakDB copies production into staging, development or a partner's
environment with every sensitive value replaced, and keeps the data useful:
foreign keys still join, formats stay valid, margins and lead times survive.

- **Consistent masking.** Codes are scrambled bijectively with format-preserving
  encryption (FF1), so primary keys stay unique and the same value maps to the
  same output in every table of a run.
- **Subsets along foreign keys.** Filter one table; its children follow.
- **Measured risk.** Linkage keys and k-anonymity are measured on the masked
  output; a risk gate can stop the run before anything is written.
- **A record of what was done.** Every run is signed (Ed25519) and leaves a
  masking report; the run key is ephemeral, so there is no mapping table to leak.
- **Built for teams.** Users with roles, four-eyes approval of every job change,
  schema-change detection, schedules, synthetic data for empty environments, a
  masked preview of any table, and custom transformers as sandboxed WebAssembly
  plugins.
- **Self-hosted and offline.** One 15 MB binary, no internet access needed.

> Türkçe: [README.tr.md](README.tr.md)

The server screenshots use synthetic demo data.

<p align="center"><img src="docs/img/run.png" alt="Example run with table counts, a subset filter, risk checks and a signed result" width="900"></p>

| Jobs | Column rules | Transformers |
|---|---|---|
| ![Jobs list](docs/img/jobs.png) | ![Job editor with a transformer per column](docs/img/job.png) | ![Transformer catalogue](docs/img/transformers.png) |

**Try the policy engine in your browser, no install:** [cloakdb.korayoner.dev](https://cloakdb.korayoner.dev/)
(the Studio: the same Rust engine compiled to WebAssembly, in English and Turkish; nothing leaves the page).

CloakDB follows the model of [Neosync](https://github.com/nucleuscloud/neosync)
(connections → jobs → runs, column transformers, subsetting along foreign
keys), whose repository was archived in August 2025, and adapts it for
commercial and operational data: exact decimal arithmetic for amounts,
entity-keyed transformations that preserve margins and lead times, and
bijective code scrambling so primary keys stay unique. The self-hosted server and Studio both support English and Turkish.
Use EN/TR and the theme switch in the header. Preferences stay in your browser.
The server embeds its fonts and interface assets in the binary.

**Status:** pre-1.0. 74 Rust tests (including the NIST FF1 vector), engine
tests in Node, an end-to-end test that runs a real `pg_dump` of 160 k rows
and server jobs (subset, destination checks, schema drift, schedules, report,
roles, approval, generation, preview) against PostgreSQL 16 and 17, the same
job tests against MySQL 8.0, MariaDB 10.11 and SQL Server 2022, and a TLS test
against a private CA.

## Install the CLI

With Rust 1.89 or newer, install the CLI and its built-in web server from [crates.io](https://crates.io/crates/cloakdb).

```sh
cargo install --locked cloakdb --version 0.8.2
cloak --version
```

## Try it

```sh
docker compose -p cloakdb -f examples/compose.yml --profile app up --build
# open http://localhost:7171 and sign in as yonetici / demo-parola-yonetici
```

The demo creates three users with known passwords: `yonetici` (admin),
`gelistirici` (developer) and `onaylayici` (approver), each with the password
`demo-parola-<name>`.

The demo starts PostgreSQL with a synthetic supply-chain database (`tedarik`)
and an empty copy of its schema (`tedarik_staging`). Every value in it is invented. Add both as connections
(`postgres://postgres:synthetic-demo-only@postgres:5432/tedarik`, then
`.../tedarik_staging`), create a job, press **Şemadan taslak oluştur** to draft
rules from the schema, and run it.

### Browser Studio

<p align="center"><img src="docs/img/studio.png" alt="CloakDB Studio: column rules on the left, masked values next to their sources on the right" width="900"></p>

The Studio writes and checks policies with no server: open a catalog, a policy
and a COPY or `pg_dump` file, and see each masked value next to its source,
the plan against the schema, the re-identification risk, and the signature
check of a run result. It follows the browser language (English or Turkish)
and remembers the EN/TR switch. It is deployed at
[cloakdb.korayoner.dev](https://cloakdb.korayoner.dev/); plugins run only on
the server and in the CLI.

To run it locally, build the module with `cargo studio`. On Windows that needs the MSVC linker from Visual Studio Build
Tools; without it, build the module in Docker:

```powershell
docker run --rm -v "${PWD}:/code" -w /code rust:1-bookworm sh -c "rustup target add wasm32-unknown-unknown && CARGO_TARGET_DIR=/tmp/t cargo studio --locked && mkdir -p ui/pkg && cp /tmp/t/wasm32-unknown-unknown/wasm/cloak_wasm.wasm ui/pkg/"
python -m http.server 8000   # then open http://localhost:8000/ui/
```

## What a run does

```
source snapshot ──► COPY (SELECT … WHERE subset) TO STDOUT
  (REPEATABLE READ,         │
   READ ONLY)               ▼
                     transformer per column ──► risk analysis (hashed, bounded)
                            │
                            ▼
destination ◄── COPY … FROM STDIN, parents first, one transaction
                COMMIT only if every table and the risk gate pass
                            │
                            ▼
                  Ed25519-signed result: policy hash, schema hash,
                  output digest, row counts, risk findings
```

- **Consistent:** every table comes from one source snapshot; a filter cannot write.
- **Atomic:** a failed table, a foreign-key violation or the risk gate rolls
  the whole destination back. No half-loaded staging.
- **Subsets keep integrity:** a filter on `purchase_orders` carries to
  `purchase_order_lines` as `po_no IN (SELECT po_no FROM purchase_orders WHERE …)`,
  down the whole foreign-key tree.
- **Streaming:** rows flow through `COPY`; nothing is written to disk.
- **Checked before writing:** the policy against the source schema, and the
  destination schema against what the policy writes (missing tables or
  columns, type or length mismatches, `NOT NULL` columns nothing fills).

## Users, roles and approval

Everyone signs in. Passwords are Argon2id; sessions are `HttpOnly`,
`SameSite=Strict` cookies that expire after 12 hours, and the server stores
only a digest of each. Five wrong passwords lock a name for 15 minutes.

| Role | Can |
| --- | --- |
| admin | everything: users, connections, settings, jobs, approval |
| developer | create, edit, plan and run jobs; test connections |
| approver | approve or reject job versions; cannot edit or run |
| viewer | read everything, change nothing |

The role a request needs is decided in one table on the server
(`crates/cloak-server/src/auth.rs`), unknown routes need admin, and writes
from another origin are refused. The first admin is created in the browser
with a one-time code printed on the server console, or with
`cloak user add --role admin` (password from `CLOAK_PASSWORD` or standard
input). `CLOAK_SERVER_TOKEN` remains as a service credential for scripts:
`Authorization: Bearer …` acts as the `api` user with the admin role.

**Change approval.** With **Ayarlar → Değişiklik onayı** on, a job runs, by
hand or on schedule, only while its current version is approved. A version
is the job's source, destination, schema, policy and options; changing the
schedule does not need approval. The approver sees what changed since the
approved version, policy as a line diff, and cannot approve a change they
made themselves. Approvals and rejections, with the rejection note, are in
the audit log.

## MySQL and MariaDB

Connections may also be `mysql://user:pass@host:3306/database` (or
`mariadb://`). A job runs between two connections of the same kind. The
source is read in one `REPEATABLE READ` consistent snapshot over the text
protocol; the destination is written in one transaction with multi-row
`INSERT`s, and "empty before loading" uses `DELETE`, children first, because
MySQL's `TRUNCATE` would commit. The database comes from each URL, so a
source `erp` can load into `erp_test`; the job's schema name is only the
prefix its policy uses for table names. Catalog, subsets, destination checks,
schema-change detection, risk, approval and reports work as for PostgreSQL.

TLS: `sslmode=disable` (the default), `require` or `verify-full`, with
`sslrootcert` or a pasted CA; both verify the chain and the host name.
`prefer` and `verify-ca` are refused: the driver cannot do them safely.
MySQL's auto-generated server certificates name no host, so they fail
`verify-full`; issue one that does. Binary columns must use `set_null` or
`default`. `examples/tedarik/mysql/` has the schema, a seeder and the
end-to-end test.

## SQL Server

Connections may be `sqlserver://user:pass@host:1433/database` (SQL Server
authentication). SQL Server has real schemas, so the job's schema (for example
`dbo`) is read and written, as with PostgreSQL. The source is read in one
`SNAPSHOT` transaction; the source database needs
`ALTER DATABASE … SET ALLOW_SNAPSHOT_ISOLATION ON`, and without it the run
stops instead of taking shared locks on production tables. Columns are read
as text with ISO date styles and written 5,000 rows per statement through one
JSON parameter expanded by `OPENJSON` (SQL Server 2016 or later); identity
and computed columns need the `default` rule. TLS:
`disable` (default), `require`, `verify-full`. SQL Server's self-generated
certificate is X.509 v1 and cannot be verified; install a v3 certificate.
`examples/tedarik/sqlserver/` has the schema and the end-to-end test.

## Synthetic data from the schema

A job can fill an empty environment without any source: **İş türü → Şemadan
sentetik veri üret**. It reads only the destination's catalog and gives each
table of the policy the requested number of rows (default 1,000, at most
1,000,000), parents first, in one transaction. Primary keys are sequential
and unique (`SUP-000001`, `1, 2, …`), foreign keys take values the parent was
just given, composite keys are de-duplicated. A column's rule is used when it
says what the value is (`default`, `set_null`, `constant`, `categorical`,
`fake`); every other column gets a value of its type within its precision and
length. Unique constraints other than the primary key and CHECK constraints
are not in the catalog: give such columns `categorical` or `constant` rules.
The catalog now carries primary keys for all three engines.

## Masked preview

The job page shows up to 50 source rows of a table, optionally filtered,
after the saved policy: read in the same read-only snapshot a run uses,
masked with a one-off key, unmasked values never sent to the browser.
Developers, approvers and admins can use it; each preview is audited.

## Plugins

A custom transformer is a WebAssembly module with no imports: it cannot
touch files, the network, the clock or randomness, so its output depends only
on the value and a key the engine derives per run and domain, like the
built-in keyed rules (equal values in a domain stay equal, nothing links
across runs). Every value runs under a fuel and a 32 MiB memory limit; a
module that traps, loops, returns invalid UTF-8 or more than 1 MiB fails the
row. Policies pin the module by SHA-256:

```sh
cloak plugin add --data-dir cloak-data examples/plugins/digit_shift.wat
# prints: { action: plugin, name: digit_shift, sha256: '…', domain: <domain> }
```

The contract is in `crates/cloak-core/src/plugin.rs` and the example is a short
WebAssembly text file. The server loads `cloak-data/plugins/*.wasm` at
start and lists them among the transformers; `cloak stream --plugin-dir`
does the same for the CLI. The interpreter is wasmi, so plugins run without
a JIT. The browser Studio is built without plugin support.

## Running it unattended

**Schema changes.** After each committed run the server keeps the source
schema it saw. The next plan and run list what changed since: tables and
columns added or removed, type, nullability, default and foreign-key changes.
A new column is never copied silently: it has no rule, so the run stops until
someone chooses one. **Politikayı şemaya uyarla** adds draft rules for new
columns and drops rules for removed ones, leaving existing rules alone.

**Schedules.** A job can carry a five-field cron expression (`30 2 * * 1-5`:
weekdays at 02:30). Schedules are read at `--utc-offset`, `+03:00` by default
(Türkiye has kept UTC+3 all year since 2016). A run that is still going when
the next one is due causes a skip, recorded in the audit log; minutes missed
while the server was down are not made up.

**Masking report.** Each committed run can be downloaded as a self-contained
HTML document for change tickets and audit files: endpoints, tables and row
counts, subset conditions, the rule on every column with counts, risk
findings, schema changes and the digests. The server checks the run's
Ed25519 signature before rendering and prints the outcome at the top. The
report holds metadata only, never row values.

**TLS.** Connection strings take libpq's `sslmode` and `sslrootcert`. When
TLS is used the server certificate is always verified, including under
`prefer` and `require`, which libpq does not verify:

| `sslmode` | TLS | Verification |
| --- | --- | --- |
| `disable` | never | none |
| `prefer` (default) | if the server offers it | chain and host name |
| `require`, `verify-full` | always | chain and host name |
| `verify-ca` | always | chain only |

Trusted roots come from the operating system, from `sslrootcert=/path/ca.pem`
on the server host, or from a CA certificate pasted into the connection
(sealed with the URL). A self-signed server certificate, such as the snakeoil
one Debian and Ubuntu packages enable, can be pasted as its own CA.
`examples/tls/check.sh` exercises every mode against a TLS-only cluster with
a private CA. Client certificates are not supported yet.

## Transformers

| Transformer | What it does | Keeps joins | Unique stays unique |
| --- | --- | --- | --- |
| `keep` | passthrough | yes | yes |
| `set_null`, `redact`, `constant` | erase | – | – |
| `default` | leave the column out; the target's DEFAULT applies (required for generated columns) | – | – |
| `token` | 64-hex keyed BLAKE3 hash | yes | yes |
| `scramble` | letters → letters, digits → digits, case and punctuation kept; `only: digits` keeps prefixes like `SUP-` | yes | **yes (bijective)** |
| `digits` | FF1 permutation of the digits, optionally only the last N | yes | yes |
| `noise` | × keyed factor in `[1+min%, 1+max%]`, exact decimals; with `key:` every value of one entity gets the same factor | without `key` | – |
| `round` | nearest multiple of `step` (generalisation) | yes | – |
| `date_shift` | ± keyed days, time and zone kept; with `key:` all dates of one entity shift together | without `key` | – |
| `fake: company_name / text` | Turkish company names; filler text never longer than the source | yes | – |
| `categorical` | keyed pick from a list | yes | – |

The example policy in [`examples/tedarik/cloak.yaml`](examples/tedarik/cloak.yaml)
shows the two patterns that matter most for commercial data:

```yaml
public.products:
  sku:        { action: scramble, domain: sku, only: digits }        # PRD-B1007 → PRD-B7184
  unit_cost:  { action: noise, domain: product_price, min_pct: -12, max_pct: 12, key: sku }
  list_price: { action: noise, domain: product_price, min_pct: -12, max_pct: 12, key: sku }
public.purchase_orders:
  order_date:    { action: date_shift, domain: po_dates, max_days: 20, key: po_no }
  delivery_date: { action: date_shift, domain: po_dates, max_days: 20, key: po_no }
```

Cost and list price of one product move by the same factor, so **margins are
exact**; order and delivery dates of one order shift by the same days, so
**lead times are exact**. The end-to-end test asserts both on 160 k rows.

### Why scramble is bijective

Codes are often primary keys. A scramble that can collide breaks the load on
the first duplicate. CloakDB permutes the digit run and the letter run of a
code independently with FF1 when they are long enough (6 digits, 5 letters)
and with a keyed permutation table of the whole small domain otherwise, so
`SUP-000 … SUP-999` maps onto itself one-to-one. The test fills that space and
checks every code comes back exactly once.

## Re-identification risk

Measured on the masked output during the run, without storing values:

- **Linkage keys:** a kept column that is almost unique per row (e.g. a
  product name) lets anyone with production access join staging rows back.
- **k-anonymity:** rows grouped by quasi-identifiers; groups smaller than `k`.

`risk_gate: high` on a job (or `cloak stream --risk-gate high`) withholds
`COMMIT`. `cloak risk --fail-on high` gates CI.

## CLI

The web app and the CLI share one engine.

```sh
cloak serve                          # web app on 127.0.0.1:7171, data in ./cloak-data
cloak user add --name ayse --role developer   # password from CLOAK_PASSWORD or stdin
cloak discover --catalog catalog.json > cloak.yaml
cloak plan     --policy cloak.yaml --catalog catalog.json
pg_dump "$PROD" | cloak stream --format pg-dump --policy cloak.yaml \
                               --audit-out audit.json --signing-key company.key | psql "$STAGING"
cloak verify   --report audit.json --pubkey company.pub
```

`postgres/catalog.sql` exports row-free schema metadata for `plan` and `discover`.

## Security model

- Connection strings are sealed with AES-256-GCM under a master key in the
  data directory; `cloak.db` alone reveals nothing.
- Every API request is authenticated and checked against the role table.
  The server listens on loopback by default. Requests with a foreign `Host`
  header are refused (DNS rebinding); writes need a JSON body and a
  same-origin `Origin` when one is sent (CSRF). Use `--secure-cookies` behind
  HTTPS.
- Every run uses a fresh 256-bit key that is zeroised afterwards: masked
  values cannot be linked across runs or reversed.
- The UI is compiled into the binary and loads nothing from elsewhere
  (`default-src 'none'`).

**What this does not guarantee.** CloakDB is provided as is, without warranty (Apache-2.0, sections 7 and 8; see [PRIVACY.md](PRIVACY.md)), and users are responsible for how they use it and for their own legal assessment. Masking direct identifiers is necessary,
not sufficient: combinations of kept columns can still single out a record.
The risk report measures that; it does not fix it. Generated values are
format-valid and may coincide with real values elsewhere, so staging data
should not be published. Logs and WAL on both servers are outside the tool.

## Performance

| Path | Workload | Result |
| --- | --- | --- |
| `pg_dump \| cloak stream \| psql` | 161,877 rows, 5 tables, scramble + noise + date shift + fake | 1.0 s end to end |
| `cloak stream`, keep + token | 2 M rows, 133 MB | ~123 MB/s, 3.7 MB RSS |
| server job, MariaDB 10.11 → MariaDB | 41,155 rows (subset of 161 k), same policy | 0.7 s |
| server job, MySQL 8.0 → MySQL | 41,155 rows (subset of 161 k), same policy | 1.6 s |
| server job, SQL Server 2022 → SQL Server | 41,155 rows (subset of 161 k), same policy | 1.6 s |
| FF1, 12 digits, 20,000 values | `fpe` crate vs the `u128` path | 66 ms vs 23 ms |

2-vCPU VM. FF1 runs on `u128` arithmetic when both halves fit (codes up to
about 40 digits), with output identical to the reference implementation;
reading and transforming a table overlap with writing it. Tables load one
after another on purpose: the destination is a single transaction, so a
failure anywhere leaves nothing behind.

## Roadmap

1. **Done:** server, connections, jobs, runs, subsetting along foreign keys,
   commercial transformers, risk gate, signed results, English and Turkish UI.
2. **Done:** verified TLS to PostgreSQL, destination schema checks,
   schema-change detection between runs, cron schedules, masking report.
3. **Done:** users and roles, four-eyes change approval, MySQL, MariaDB and SQL Server.
4. **Done:** synthetic data from the schema, masked preview, WebAssembly
   plugins, FF1 fast path, overlapped reading and writing, OPENJSON loading
   for SQL Server.
5. **Next:** client certificates for PostgreSQL, `verify-ca` for MySQL and SQL
   Server, `UNIQUE` and `CHECK` constraints in synthetic data, and a plan
   check that plugin output fits the column.

## Repository

```
crates/cloak-core     engine: COPY parsing, transformers, risk analysis
crates/cloak-crypto   run keys, FF1 formats, Ed25519 attestations
crates/cloak-faker    embedded Turkish dictionaries
crates/cloak-policy   policy, catalog preflight, discover
crates/cloak-server   cloak serve: REST API, auth, approval, SQLite store,
                      PostgreSQL, MySQL/MariaDB and SQL Server engines,
                      job runner, scheduler, reports
crates/cloak-cli      the cloak binary
crates/cloak-wasm     the engine for the browser playground
web/                  web app (English and Turkish), compiled into the binary
ui/                   browser Studio (English and Turkish), on GitHub Pages
docs/img/             screenshots
examples/tedarik      synthetic supply-chain database, policy, e2e tests
examples/tls          TLS checks against a private CA
examples/plugins      example WebAssembly plugin
```

## Further reading

- [ARCHITECTURE.md](ARCHITECTURE.md): how the engine, server and runners fit together
- [SECURITY.md](SECURITY.md): threat model and how to report a vulnerability
- [PRIVACY.md](PRIVACY.md): privacy notice and disclaimer (no warranty, user responsibility; KVKK and GDPR), in English and Turkish
- [CHANGELOG.md](CHANGELOG.md): what changed in each version
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing, and what a change needs
- [CITATION.cff](CITATION.cff): how to cite CloakDB
- [schemas/cloak-policy.schema.json](schemas/cloak-policy.schema.json): JSON Schema for policy files, for editor completion

## License

Apache-2.0

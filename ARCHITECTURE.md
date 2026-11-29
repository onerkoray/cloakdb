# Architecture

```
stdin ──► line reader (≤1 MiB, UTF-8, COPY escapes) ──► header match ──► per-column
          │                                              against policy   transformer
          └─ pg-dump mode: non-COPY SQL passes through                        │
                                                                              ▼
stdout ◄── BEGIN … COPY … \. … COMMIT  (COMMIT only after full validation) ◄──┘
             └─ BLAKE3 tee ──► attestation (Ed25519, after commit only)
```

## Crates

| Crate | Responsibility | Depends on |
| --- | --- | --- |
| `cloak-crypto` | `RootKey`, domain KDF, `Tokenizer`, FF1 formats, attestation | aes, fpe, blake3, ed25519-dalek, sha2 |
| `cloak-faker` | Turkish company names and filler text; keyed deterministic streams | cloak-crypto, blake3 |
| `cloak-policy` | policy parsing, catalog preflight (`plan`), `discover` | cloak-faker (output lengths) |
| `cloak-core` | streaming engine, statistics, output digest | the three above |
| `cloak-server` | `cloak serve`: REST API, SQLite store, sealed secrets, job runner, embedded web app | core, crypto, policy |
| `cloak-cli` | `serve`, `check`, `plan`, `discover`, `stream`, `risk`, `keygen`, `verify` | all |
| `cloak-wasm` | the engine behind one JSON export for the Studio | core, crypto, policy |

## Key hierarchy

```
RootKey (256 bit; OS RNG per run, or --key-env)
  └─ BLAKE3 derive_key(context = purpose, material = root ‖ 0 ‖ domain)
       ├─ token  → keyed BLAKE3 → 64 hex
       ├─ fpe    → AES-256 key for FF1, radix 10
       └─ faker  → keyed BLAKE3 XOF → dictionary indices
```

BLAKE3's `derive_key` mode is used in place of HKDF: it is a dedicated KDF
with domain-separated contexts and avoids a second hash construction.
Purposes are separated by context string, domains by key material, so a
token and an FF1 key for the same domain are independent.

The faker uses the BLAKE3 extendable output as its deterministic stream
rather than seeding a separate PRNG (e.g. ChaCha20). One primitive, no
seed-truncation questions, and indices are drawn from 128 bits so modulo bias
is negligible.

## Transformers

Every keyed transformer derives its key from the run key and its *domain*,
so equal inputs in one domain give equal outputs (joins survive) and
different domains are unlinkable.

| Transformer | Mechanism | Bijective |
| --- | --- | --- |
| `token` | keyed BLAKE3, hex | yes (collision-resistant) |
| `digits` | FF1 (AES-256, radix 10) on all digits or the last N | yes |
| `scramble` | digit run: FF1 radix 10 from 6 digits, letter run: FF1 radix 26 from 5 letters; shorter runs use a keyed permutation table of the whole domain (at most 26⁴ entries, built once); the skeleton of fixed characters is the tweak | yes, at every length |
| `noise` | value × (1 + p/100), p keyed from the value or from the `key` column; `rust_decimal` arithmetic, scale kept | no |
| `round` | nearest multiple of `step`, exact decimal | no |
| `date_shift` | ± keyed days on the leading `YYYY-MM-DD`, civil-day arithmetic; time and zone kept; keyed from the value or the `key` column | no |
| `fake`, `categorical` | dictionary or list pick from a keyed BLAKE3 XOF | no |

Keying `noise` and `date_shift` by an entity column is what keeps derived
quantities exact: all prices of one SKU share a factor (margins survive), all
dates of one order share a shift (lead times survive). Without a key, equal
values stay equal instead (joins on amounts or dates survive).

Inputs that do not parse (`noise` on text, `date_shift` on `infinity`) follow
`on_invalid`: stop the run (default), NULL or `[redacted]`.

## Server

`cloak serve` is one process with one data directory:

- `cloak.db` (SQLite, WAL): connections, jobs, runs, run events, audit log,
  settings. Never rows from user databases.
- `master.key`: 256-bit key that seals connection strings and the server's
  Ed25519 signing key with AES-256-GCM.

A run (`runner.rs`) opens the source in `REPEATABLE READ READ ONLY`, reads
the schema catalog from that snapshot, refuses if `plan` finds issues,
orders tables parents-first, propagates subset filters down foreign keys
(`col IN (SELECT pcol FROM parent WHERE …)`, nullable references may be
NULL), and streams each table `COPY … TO STDOUT` → `TableTransformer` →
`COPY … FROM STDIN` in 256 KiB chunks. The destination transaction commits
only after every table and the risk gate passed; a restart marks running
runs as failed. Cancellation is checked between chunks.

Before the destination transaction opens, the runner reads the destination
catalog and `Catalog::check_destination` compares it with what the policy
writes; it also diffs the source catalog against the one stored with the job
after its last committed run (`Catalog::diff`, `cloak-policy/src/drift.rs`)
and logs each change. The stored catalog is replaced only on COMMIT.

Connections (`tls.rs`) lift `sslmode` and `sslrootcert` out of the
connection string, because tokio-postgres knows neither `verify-*` nor root
files, and build a rustls client on the `ring` provider. `verify-ca` wraps
the WebPKI verifier and accepts only a host-name mismatch; chain, validity
and handshake signatures are still checked. A pasted CA is stored with the
URL as one sealed JSON value; older bare-URL values still open.

The scheduler (`schedule.rs`) wakes two seconds into each minute, evaluates
every job's cron expression at the configured UTC offset for the minutes
since its last wake (at most one day back), and starts due jobs through the
same path as the API. A job with a run in progress is skipped and audited.

Authentication (`auth.rs`) runs as middleware before every handler: Host
check, same-origin check for writes, then a bearer service token or a session
cookie, then the role table `required(method, path)`, deny by default. The
acting user travels to handlers as a request extension and into the audit
log. Approval (`approval.rs`) fingerprints a job as BLAKE3 over the canonical
JSON of its source, destination, schema, policy and options without the
schedule; `launch` refuses a job whose fingerprint is not the approved one,
so the API and the scheduler share the same gate.

`engine.rs` puts PostgreSQL and MySQL behind one connection type. The runner
is engine-agnostic up to the table copy: the `Pump` transforms, digests and
risk-counts COPY text rows, and `copy_pg` (COPY out/in) or `copy_mysql`
(text-protocol rows escaped into COPY text, multi-row `INSERT`s with bound
parameters) moves them. MySQL tables are addressed in each connection's own
database; the job's schema name is a label for policy keys.

SQL Server (`mssql.rs`) follows the MySQL pattern with real schemas: columns
are read through `CONVERT(nvarchar(max), …)` with ISO date styles and written
as `nvarchar` parameters. `generate.rs` plans synthetic rows from the catalog
(sequential primary keys, parent-drawn foreign keys, rule-guided or
type-based values) and the runner loads them through the same writers.
`preview.rs` reads a bounded sample in a read-only snapshot and returns only
transformed rows.

`cloak-core/src/plugin.rs` runs WebAssembly plugins in wasmi with portable
dispatch, fuel metering and a memory limiter; modules are validated, must
not import anything, and are looked up by name and pinned SHA-256. FF1 in
`cloak-crypto/src/fpe.rs` has a `u128` implementation of Algorithm 7 for
inputs whose halves and PRF output fit, tested against the `fpe` crate on
every length it covers. Each table copy in the runner is a reader future
(read, transform, digest, risk) and a writer future joined over a bounded
channel.

`report.rs` renders a committed run's attestation as Turkish HTML after
verifying its signature against the server key; every value is escaped.

The API (`api.rs`) is JSON only. A middleware rejects foreign `Host`
headers (DNS rebinding) and, when configured, requests without the bearer
token; non-loopback listening requires the token. The web app (`web/`) is
compiled into the binary with a `default-src 'none'` CSP.

## Trust boundary

The caller supplies the policy and the target migrations. The source stream
is data. In `copy` mode anything outside the COPY grammar is rejected. In
`pg-dump` mode non-COPY lines pass through, but **any line beginning with
`COPY ` must parse and match the policy**: an unrecognised header (for
example a quoted identifier) stops the run instead of letting its data rows
through verbatim. Output headers are rebuilt from validated identifiers.
Errors report line numbers and categories, never values.

The process can emit part of a transaction before detecting a later error;
a PostgreSQL session that ends before `COMMIT` rolls it back. Use
`psql -X -v ON_ERROR_STOP=1` and check every exit status in the pipeline.

## Risk analysis

`RiskAnalyzer` sees each output row exactly as staging will (rows are built
in a buffer first). Per table it keeps, for every `keep` column, counts of
distinct values and, for the quasi-identifier set, counts of value
combinations. Keys are the first 128 bits of keyed BLAKE3 under a
`Purpose::Risk` sub-key, with length-prefixed parts; values are never kept.
Maps are capped (250 k per column, 1 M combinations per table); past the cap
the report marks figures as lower bounds.

Default quasi-identifiers are the `keep` columns minus id-like names (`id`,
`*_id`, `*_no`, …): id columns would make every row unique and drown the
signal, so they are reported separately as linkage keys instead. A `keep`
column at least 95 % distinct over 20+ values is a linkage key (high). Rows
below `k` are high at 5 % or more of the table, medium otherwise. The gate
is checked before `COMMIT`, which is what makes it enforceable.

## Studio and the WebAssembly boundary

`cloak-wasm` exposes `cloak_alloc`, `cloak_free` and `cloak_call` (JSON in,
JSON out); `abi.rs` holds the only `unsafe` code in the workspace. Without
`wasm-bindgen` there is no generated glue and the module imports nothing,
which `ui/engine.test.mjs` asserts. `getrandom` is compiled out for wasm:
the page passes 32 bytes from `crypto.getRandomValues` for each ephemeral
run key. Editors round-trip through `parse` and `render`, so the browser
and the CLI share one YAML serializer and one validator.

The UI is plain ES modules with no build step and no third-party code.
Every value reaches the DOM through `textContent`; the CSP forbids inline
scripts and styles and any origin other than the page's own.

## Catalog preflight

`postgres/catalog.sql` exports row-free metadata: nullability, generated or
identity columns, text capacity (`text`, `varchar(n)`, `char(n)`) and
foreign keys. `plan` checks exact coverage both ways, rule/column fit (null
on `NOT NULL`, token or fake output longer than `varchar(n)`, numeric or
date rules on columns of another type) and that both sides of every foreign key use
the identical, equality-preserving rule. `discover` drafts a policy from
column names, copies parent rules onto foreign-key children, and falls back
to `set_null`/`keep` with a `REVIEW` note where a rule would not fit.

## Next milestones

See the roadmap in the README. Engineering items:

1. `u128` FF1 fast path for ≤ 19 digits, verified against the `fpe` crate and
   NIST vectors (expected several-fold speed-up on PII-heavy tables).
2. Chunked parallel workers with ordered output (rayon), keeping bounded memory.
3. JSON-path rules for `jsonb`; date shifting and generalisation rules that
   act on the risk report (e.g. birth date to year).
4. PostgreSQL source adapter that takes catalog and data under one snapshot,
   so a schema change between `catalog.sql` and `pg_dump` cannot occur.
5. Logical-replication (CDC) mode. Needs a persistent key and recovery semantics.

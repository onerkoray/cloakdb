# Security policy

## Reporting

Report vulnerabilities privately through GitHub's
**Security → Report a vulnerability** on this repository, or by email to
iletisim@korayoner.dev. Include the version
(`cloak --version`), the smallest synthetic reproduction and the boundary you
believe is affected. Please do not open public issues for security findings
and never attach real personal data.

## In scope

- Any path where a source value reaches the output under a rule other than `keep`.
- Passthrough of data rows in `--format pg-dump`.
- Recovering or distinguishing run keys from outputs or attestations.
- Attestation forgery, or a verified report that does not match its output.
- Collisions in `scramble` or `digits` on valid inputs (they must be bijections).
- Any way for the Studio to send opened data off the page.
- Reading connection strings or the signing key without the master key.
- Reaching the server API from another origin (DNS rebinding, CSRF) or
  without authentication; doing more than a role allows; keeping access
  after a password change, role change or account disable.
- Running a job whose current version is not approved while approval is on,
  or approving one's own change.
- A masked preview that returns a value its rule should have changed, or
  that writes to the source.
- A plugin that reaches anything outside its own memory (files, network,
  clock, host memory), escapes its fuel or memory limits, or runs although
  its SHA-256 differs from the policy's pin.
- A run that commits partially, or commits after a failed table or risk gate.
- Risk reports, masking reports or attestations that contain source values.
- A TLS connection that succeeds although the certificate chain, validity or
  (except under `verify-ca`) host name does not check out.
- A scheduled run that starts while another run of the same job is in progress.

## Out of scope

- Re-identification through columns the policy marks `keep`.
- Frequency analysis of deterministic outputs (documented behaviour).
- Logs, WAL, swap or shell history on the source or target hosts.

## Operational guidance

Keep production dumps, credentials, signing keys, `--key-env` keys and the
server's data directory (`master.key`, `cloak.db`) out of the project tree.
Back up `master.key` separately from `cloak.db`. Give the source connection a
read-only role. Use `sslmode=verify-full` for connections that cross a network you do not control; `prefer` falls back to plain text when the server offers no TLS. Review every `keep` declaration before loading data into a
shared environment. Use restricted target permissions and trust the schema
being loaded, including its triggers. Catalogs expose table, column and
foreign-key names; share them like other internal schema documentation.
The Studio processes catalogs, policies and data files in memory, in a
WebAssembly module with no imports, under a CSP that allows no other origin.
It writes nothing to browser storage. Prefer synthetic or sampled data there
anyway: a screen can be seen.

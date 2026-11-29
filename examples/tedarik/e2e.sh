#!/usr/bin/env bash
# End-to-end test against a real PostgreSQL server, through both the CLI
# (pg_dump | cloak stream | psql) and the server (cloak serve, REST API).
# Needs psql, pg_dump, python3 and libpq settings (PGHOST, PGUSER, PGPASSWORD).
# Creates and drops cloak_e2e_* databases.
set -euo pipefail
cd "$(dirname "$0")"
CLOAK=${CLOAK:-cloak}
ROWS=${ROWS:-50000}
export PGOPTIONS="${PGOPTIONS:-} -c client_min_messages=warning"
psql_() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }
at() { psql -X -At -v ON_ERROR_STOP=1 "$@"; }
work=$(mktemp -d)
server_pid=
trap '[[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null; rm -rf -- "$work"' EXIT

for db in cloak_e2e_prod cloak_e2e_staging cloak_e2e_api cloak_e2e_blocked cloak_e2e_gen; do
  psql_ -d postgres -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db"
done
psql_ -d cloak_e2e_prod -f source.sql > /dev/null
psql_ -d cloak_e2e_prod -v rows="$ROWS" -f scale.sql
at -d cloak_e2e_prod -v cloak_schema=public -f ../../postgres/catalog.sql > "$work/catalog.json"
"$CLOAK" plan --policy cloak.yaml --catalog "$work/catalog.json" > /dev/null
"$CLOAK" keygen --out "$work/signer" 2> /dev/null

# 1. CLI: pg_dump | cloak stream | psql
start=$(date +%s.%N)
set +e
pg_dump --no-owner --no-privileges -d cloak_e2e_prod |
  "$CLOAK" stream --format pg-dump --policy cloak.yaml --catalog "$work/catalog.json" \
    --audit-out "$work/audit.json" --signing-key "$work/signer.key" 2> /dev/null |
  psql_ -d cloak_e2e_staging > /dev/null
statuses=("${PIPESTATUS[@]}")
set -e
end=$(date +%s.%N)
[[ "${statuses[*]}" == "0 0 0" ]] || { echo "pipeline failed: ${statuses[*]}"; exit 1; }
"$CLOAK" verify --report "$work/audit.json" --pubkey "$work/signer.pub" 2> /dev/null

python3 - <<'PY'
import subprocess, statistics
def q(db, sql):
    return subprocess.run(["psql", "-X", "-At", "-d", db, "-c", sql], check=True, capture_output=True, text=True).stdout.splitlines()
P, S = "cloak_e2e_prod", "cloak_e2e_staging"
for t in ["suppliers", "products", "purchase_orders", "purchase_order_lines", "contracts"]:
    assert q(P, f"select count(*) from {t}") == q(S, f"select count(*) from {t}"), t
# Bijective scramble on the full SUP-000..999 space: every code still present exactly once.
assert sorted(q(S, "select supplier_code from suppliers where supplier_code ~ '^SUP-[0-9]{3}$'")) == [f"SUP-{i:03d}" for i in range(1000)]
# Margins: unit_cost and list_price share a factor per SKU.
ratios = lambda db: sorted(float(x) for x in q(db, "select round(list_price / unit_cost, 4) from products"))
diff = max(abs(a - b) for a, b in zip(ratios(P), ratios(S)))
assert diff < 0.01, f"margins drifted by {diff}"
# Lead times: order and delivery dates shift together per order.
lead = lambda db: sorted(int(x) for x in q(db, "select delivery_date - order_date from purchase_orders"))
assert lead(P) == lead(S), "lead times changed"
total = lambda db: float(q(db, "select sum(total_amount) from purchase_orders")[0])
assert 0.9 < total(S) / total(P) < 1.1, "order totals left the ±10% band"
assert not set(q(P, "select company_name from suppliers")) & set(q(S, "select company_name from suppliers")), "a company name survived"
assert q(S, "select count(*) from contracts where loaded_at is null") == ["0"], "default column not filled"
assert q(S, "select bool_and(risk_score * 2 = round(risk_score * 2)) from suppliers") == ["t"], "risk_score not on 0.5 steps"
print("cli: counts, bijective codes, margins, lead times, totals, defaults ok")
PY

# 2. Risk gate: product_name is kept and unique, i.e. a linkage key.
set +e
pg_dump --no-owner --no-privileges -d cloak_e2e_prod | "$CLOAK" risk --format pg-dump --policy cloak.yaml --fail-on high > "$work/risk.json" 2> /dev/null
risk_status=$?
set -e
[[ "$risk_status" == 1 ]] && grep -q '"linkage_key"' "$work/risk.json"

# 3. Server: connections, job with a subset filter, run, signed result.
pg_dump --schema-only --no-owner -d cloak_e2e_prod | psql_ -d cloak_e2e_api > /dev/null
pg_dump --schema-only --no-owner -d cloak_e2e_prod | psql_ -d cloak_e2e_gen > /dev/null
export CLOAK_E2E_TOKEN=e2e-service-token-not-a-secret-0001
for user in gelistirici:developer onaylayici:approver izleyici:viewer; do
  CLOAK_PASSWORD="e2e-password-${user%%:*}" "$CLOAK" user add --data-dir "$work/server" --name "${user%%:*}" --role "${user##*:}" 2> /dev/null
done
"$CLOAK" plugin add --data-dir "$work/server" ../plugins/digit_shift.wat > "$work/plugin-rule" 2> /dev/null
CLOAK_SERVER_TOKEN=$CLOAK_E2E_TOKEN "$CLOAK" serve --data-dir "$work/server" --listen 127.0.0.1:17171 2> "$work/server.log" &
server_pid=$!
python3 - "$work" <<'PY'
import json, os, sys, time, urllib.request, urllib.error, urllib.parse, subprocess, http.cookiejar
work = sys.argv[1]
base = "http://127.0.0.1:17171/api"
def call(method, path, body=None, opener=None, headers=None):
    h = {"content-type": "application/json"}
    if opener is None: h["authorization"] = "Bearer " + os.environ["CLOAK_E2E_TOKEN"]
    h.update(headers or {})
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(), headers=h)
    with (opener or urllib.request.build_opener()).open(req) as r:
        return json.load(r)
for _ in range(100):
    try: call("GET", "/info"); break
    except Exception: time.sleep(0.1)
env = lambda k, d="": os.environ.get(k, d)
def url(db):
    parts = [f"host={env('PGHOST', 'localhost')}", f"user={env('PGUSER', 'postgres')}", f"dbname={db}"]
    if env("PGPASSWORD"): parts.append(f"password={env('PGPASSWORD')}")
    if env("PGPORT"): parts.append(f"port={env('PGPORT')}")
    return " ".join(parts)
src = call("POST", "/connections", {"name": "prod", "url": url("cloak_e2e_prod")})["id"]
dst = call("POST", "/connections", {"name": "api", "url": url("cloak_e2e_api")})["id"]
job = call("POST", "/jobs", {"name": "e2e", "source_id": src, "destination_id": dst, "schema_name": "public",
           "policy": open("cloak.yaml").read(),
           "options": {"truncate": True, "filters": {"public.purchase_orders": "order_date < '2026-03-01'"}}})["id"]
assert call("POST", f"/jobs/{job}/plan")["ready"]
run = call("POST", f"/jobs/{job}/runs")["id"]
for _ in range(600):
    r = call("GET", f"/runs/{run}")
    if r["status"] != "running": break
    time.sleep(0.2)
assert r["status"] == "succeeded", r
q = lambda db, sql: subprocess.run(["psql", "-X", "-At", "-d", db, "-c", sql], check=True, capture_output=True, text=True).stdout.strip()
want = q("cloak_e2e_prod", "select count(*) from purchase_order_lines l join purchase_orders o using (po_no) where o.order_date < '2026-03-01'")
assert q("cloak_e2e_api", "select count(*) from purchase_order_lines") == want, "subset did not follow the foreign key"
open(f"{work}/run.json", "w").write(json.dumps(r["result"]))
open(f"{work}/server.pub", "w").write(call("GET", "/info")["signing_public_key"])
print(f"server: run {run} wrote {r['rows']} rows; subset followed foreign keys ({want} order lines)")

def wait(run):
    for _ in range(600):
        r = call("GET", f"/runs/{run}")
        if r["status"] != "running": return r
        time.sleep(0.2)
def refused(method, path, body=None, opener=None, status=None, headers=None):
    try: call(method, path, body, opener, headers)
    except urllib.error.HTTPError as e:
        assert status is None or e.code == status, (path, e.code, status)
        return json.load(e)["error"]
    raise AssertionError(f"{path} was accepted")
sql = lambda db, s: subprocess.run(["psql", "-X", "-q", "-d", db, "-c", s], check=True, capture_output=True)
events = lambda run: " | ".join(e["message"] for e in call("GET", f"/runs/{run}/events"))
loaded = q("cloak_e2e_api", "select count(*) from purchase_order_lines")

# The masking report: signature checked against this server's key, metadata only.
rep = call("GET", f"/runs/{run}/report")
assert rep["filename"].endswith(".html") and 'class="verdict good"' in rep["html"], rep["html"][:400]
assert "public.purchase_order_lines" in rep["html"] and "<script" not in rep["html"]
for name in q("cloak_e2e_prod", "select company_name from suppliers limit 20").splitlines():
    assert name not in rep["html"], "a source value reached the report"

# The committed run stored the source schema; nothing has changed since.
p = call("POST", f"/jobs/{job}/plan")
assert p["ready"] and p["has_snapshot"] and p["changes"] == [] and p["destination"]["issues"] == [], p

# Destination that cannot take the rows: a NOT NULL column without a default.
sql("cloak_e2e_api", "ALTER TABLE contracts ADD COLUMN approved_by text NOT NULL DEFAULT 'x'; ALTER TABLE contracts ALTER COLUMN approved_by DROP DEFAULT")
p = call("POST", f"/jobs/{job}/plan")
assert not p["ready"] and [i["code"] for i in p["destination"]["issues"]] == ["destination_required_column_not_loaded"], p
r = wait(call("POST", f"/jobs/{job}/runs")["id"])
assert r["status"] == "failed" and "hedef şema" in r["error"], r
assert "public.contracts.approved_by" in events(r["id"])
assert q("cloak_e2e_api", "select count(*) from purchase_order_lines") == loaded, "a refused run wrote rows"
sql("cloak_e2e_api", "ALTER TABLE contracts DROP COLUMN approved_by")

# Source drift: a new column is reported against the stored schema and blocks the run.
sql("cloak_e2e_prod", "ALTER TABLE contracts ADD COLUMN review_note text")
p = call("POST", f"/jobs/{job}/plan")
assert {"kind": "column_added", "table": "public.contracts", "column": "review_note", "after": "text"} in p["changes"], p
assert not p["ready"] and any(i["code"] == "uncovered_column" for i in p["report"]["issues"]), p
r = wait(call("POST", f"/jobs/{job}/runs")["id"])
assert r["status"] == "failed" and "şema değişikliği: public.contracts.review_note: yeni kolon" in events(r["id"]), events(r["id"])
sql("cloak_e2e_prod", "ALTER TABLE contracts DROP COLUMN review_note")

# Schedules: validated on save, next run listed.
body = call("GET", f"/jobs/{job}")
body = {k: body[k] for k in ("name", "source_id", "destination_id", "schema_name", "policy", "options")}
assert "minute" in refused("PUT", f"/jobs/{job}", {**body, "options": {**body["options"], "schedule": "61 * * * *"}})
call("PUT", f"/jobs/{job}", {**body, "options": {**body["options"], "schedule": "30 2 * * 1-5"}})
listed = [j for j in call("GET", "/jobs") if j["id"] == job][0]
assert listed["next_run"].endswith("02:30:00+03:00"), listed
preview = call("GET", "/schedule/preview?expr=" + urllib.parse.quote("0 0 29 2 *"))
assert len(preview["next"]) == 5 and all("-02-29T" in t for t in preview["next"]), preview
print("server: plan reports destination fit and schema drift; refused runs wrote nothing; schedules validated")

# Users and roles: cookie sessions, the role table, CSRF and login throttling.
def session(name, password):
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    call("POST", "/session", {"name": name, "password": password}, opener)
    return opener
anon = urllib.request.build_opener()
dev = session("gelistirici", "e2e-password-gelistirici")
app = session("onaylayici", "e2e-password-onaylayici")
view = session("izleyici", "e2e-password-izleyici")
assert call("GET", "/me", opener=dev) == {"name": "gelistirici", "role": "developer"}
refused("GET", "/jobs", opener=anon, status=401)
assert call("GET", "/setup", opener=anon) == {"needed": False}
refused("POST", "/setup", {"code": "X", "name": "x", "password": "y" * 12}, anon, 409)
assert len(call("GET", "/jobs", opener=view)) == 1
refused("PUT", f"/jobs/{job}", body, view, 403)
refused("POST", "/connections", {"name": "x", "url": "postgres://x/y"}, dev, 403)
refused("GET", "/users", opener=dev, status=403)
refused("POST", f"/jobs/{job}/runs", opener=app, status=403)
refused("POST", f"/jobs/{job}/plan", opener=dev, headers={"origin": "http://evil.example"}, status=403)
for _ in range(5): refused("POST", "/session", {"name": "izleyici", "password": "wrong-password-123"}, anon, 401)
refused("POST", "/session", {"name": "izleyici", "password": "e2e-password-izleyici"}, anon, 429)

# Masked preview: rows after the rules, never the source values; not for viewers.
pv = call("POST", f"/jobs/{job}/preview", {"table": "public.suppliers", "filter": "city is not null", "limit": 5}, dev)
assert len(pv["rows"]) == 5 and "company_name" in pv["columns"], pv
names = set(q("cloak_e2e_prod", "select company_name from suppliers").splitlines())
i = pv["columns"].index("company_name")
assert not names & {r[i] for r in pv["rows"]}, "an unmasked value reached the preview"
refused("POST", f"/jobs/{job}/preview", {"table": "public.suppliers"}, view, 403)
refused("POST", f"/jobs/{job}/preview", {"table": "public.suppliers", "filter": "1=1; drop table suppliers"}, dev, 400)

# WebAssembly plugin: installed by the CLI, listed, pinned, run inside a job.
plugin = [t for t in call("GET", "/transformers") if t["id"] == "plugin:digit_shift"][0]
rule = open(os.path.join(sys.argv[1], "plugin-rule")).read().strip().replace("<domain>", "notes")
assert plugin["sha256"] in rule
pol = open("cloak.yaml").read().replace("{ action: fake, kind: text, domain: notes }", rule)
pjob = call("POST", "/jobs", {"name": "plugin", "source_id": src, "destination_id": dst, "schema_name": "public", "policy": pol,
            "options": {"truncate": True, "filters": {"public.purchase_orders": "order_date < '2026-02-01'"}}})["id"]
pv = call("POST", f"/jobs/{pjob}/preview", {"table": "public.purchase_orders", "filter": "notes ~ '[0-9]'", "limit": 5}, dev)
src_notes = set(q("cloak_e2e_prod", "select notes from purchase_orders where notes ~ '[0-9]'").splitlines())
i = pv["columns"].index("notes")
assert pv["rows"] == [] or not ({r[i] for r in pv["rows"]} <= src_notes), pv
pr = wait(call("POST", f"/jobs/{pjob}/runs")["id"])
assert pr["status"] == "succeeded", (pr, [e["message"] for e in call("GET", f"/runs/{pr['id']}/events")])
assert any(c["rule"] == "plugin:digit_shift" for c in pr["result"]["payload"]["columns"])
bad = pol.replace(plugin["sha256"], "0" * 64)
bjob = call("POST", "/jobs", {"name": "plugin-bad", "source_id": src, "destination_id": dst, "schema_name": "public", "policy": bad, "options": {"truncate": True}})["id"]
br = wait(call("POST", f"/jobs/{bjob}/runs")["id"])
assert br["status"] == "failed" and "pins" in br["error"], br

# Change approval: four eyes, version-bound, enforced for manual and scheduled runs.
call("PUT", "/settings", {"approval_required": True})
j = call("GET", f"/jobs/{job}", opener=dev)
assert j["approval"]["state"] == "pending", j["approval"]
assert "not approved" in refused("POST", f"/jobs/{job}/runs", opener=dev, status=409)
refused("POST", f"/jobs/{job}/approve", {"hash": j["approval"]["hash"]}, dev, 403)
refused("POST", f"/jobs/{job}/approve", {"hash": "0" * 64}, app, 409)
call("POST", f"/jobs/{job}/approve", {"hash": j["approval"]["hash"]}, app)
assert call("GET", f"/jobs/{job}", opener=dev)["approval"]["state"] == "approved"
r = wait(call("POST", f"/jobs/{job}/runs", opener=dev)["id"])
assert r["status"] == "succeeded", r
# A schedule change keeps the approval; a content change does not.
call("PUT", f"/jobs/{job}", {**body, "options": {**body["options"], "schedule": "45 3 * * *"}}, dev)
assert call("GET", f"/jobs/{job}", opener=dev)["approval"]["state"] == "approved"
call("PUT", f"/jobs/{job}", {**body, "options": {**body["options"], "truncate": True, "risk_gate": "high"}}, dev)
j = call("GET", f"/jobs/{job}", opener=app)
assert j["approval"]["state"] == "pending" and j["approval"]["updated_by"] == "gelistirici", j["approval"]
assert j["approval"]["approved_snapshot"]["options"].get("risk_gate") is None
call("POST", f"/jobs/{job}/reject", {"note": "risk kapısı neden açıldı?"}, app)
assert call("GET", f"/jobs/{job}", opener=dev)["approval"]["rejected_note"] == "risk kapısı neden açıldı?"
# The person who made the change cannot approve it, whatever their role.
call("PUT", f"/jobs/{job}", {**body, "options": {**body["options"], "truncate": True}})
assert "someone else" in refused("POST", f"/jobs/{job}/approve", {"hash": call("GET", f"/jobs/{job}")["approval"]["hash"]}, status=403)
call("PUT", "/settings", {"approval_required": False})
audit = call("GET", "/audit")
actors = {(a["actor"], a["action"]) for a in audit}
assert {("onaylayici", "job.approve"), ("onaylayici", "job.reject"), ("gelistirici", "run.start"), ("api", "settings.update")} <= actors, actors
print("server: roles enforced, sessions and throttling work, approvals are four-eyes and version-bound")

# Synthetic data from the schema into an empty database: keys unique, references resolve.
gen = call("POST", "/connections", {"name": "gen", "url": url("cloak_e2e_gen")})["id"]
gjob = call("POST", "/jobs", {"name": "gen", "source_id": gen, "destination_id": gen, "schema_name": "public",
            "policy": open("cloak.yaml").read(),
            "options": {"truncate": True, "generate": {"default_rows": 300, "rows": {"public.purchase_order_lines": 3000}}}})["id"]
refused("POST", "/jobs", {"name": "gen2", "source_id": gen, "destination_id": src, "schema_name": "public",
        "policy": open("cloak.yaml").read(), "options": {"generate": {}}}, status=400)
assert call("POST", f"/jobs/{gjob}/plan")["ready"]
r = wait(call("POST", f"/jobs/{gjob}/runs")["id"])
assert r["status"] == "succeeded", (r, [e["message"] for e in call("GET", f"/runs/{r['id']}/events")])
G = "cloak_e2e_gen"
assert q(G, "select count(*) from suppliers") == "300" and q(G, "select count(*) from purchase_order_lines") == "3000"
assert q(G, "select count(*) from purchase_order_lines l left join purchase_orders o using (po_no) where o.po_no is null") == "0"
assert q(G, "select count(distinct supplier_code) from suppliers") == "300"
assert q(G, "select min(supplier_code) from suppliers") == "SUP-000001"
assert q(G, "select count(*) from contracts where loaded_at is null") == "0"
assert call("GET", f"/runs/{r['id']}")["result"]["payload"]["mode"] == "generate"
print(f"server: generated {r['rows']} rows from the schema; keys unique, references resolve")
PY
"$CLOAK" verify --report "$work/run.json" --pubkey "$work/server.pub" 2> /dev/null

# 4. Schema drift after the catalog was taken: the run stops, nothing loads.
psql_ -d cloak_e2e_prod -c "ALTER TABLE public.suppliers ADD COLUMN discount_note text DEFAULT 'gizli'"
set +e
pg_dump --no-owner --no-privileges -d cloak_e2e_prod |
  "$CLOAK" stream --format pg-dump --policy cloak.yaml --catalog "$work/catalog.json" 2> "$work/err" |
  tee "$work/blocked.sql" | psql_ -d cloak_e2e_blocked > /dev/null
statuses=("${PIPESTATUS[@]}")
set -e
[[ "${statuses[1]}" == 1 ]] && grep -q "columns differ from policy" "$work/err"
! grep -q "gizli" "$work/blocked.sql"
[[ "$(at -d cloak_e2e_blocked -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")" == 0 ]]

rows=$(at -d cloak_e2e_staging -c "SELECT (SELECT count(*) FROM suppliers) + (SELECT count(*) FROM products) + (SELECT count(*) FROM purchase_orders) + (SELECT count(*) FROM purchase_order_lines) + (SELECT count(*) FROM contracts)")
printf 'e2e ok: %s rows through pg_dump | cloak | psql in %.1fs; server job ok; risk gate and drift checks ok\n' \
  "$rows" "$(awk -v a="$start" -v b="$end" 'BEGIN { print b - a }')"

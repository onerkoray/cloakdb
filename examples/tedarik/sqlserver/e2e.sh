#!/usr/bin/env bash
# End-to-end test of a server job between two SQL Server databases.
# Needs python3 with python-tds (pip install python-tds) and a server
# reachable with DB_HOST, DB_PORT, DB_USER and DB_PASSWORD (allowed to
# create databases). Creates and drops cloak_e2e_ms_* databases.
set -euo pipefail
cd "$(dirname "$0")"
export CLOAK=${CLOAK:-cloak} ROWS=${ROWS:-20000}
export DB_HOST=${DB_HOST:-127.0.0.1} DB_PORT=${DB_PORT:-1433} DB_USER=${DB_USER:-sa} DB_PASSWORD=${DB_PASSWORD:-}
work=$(mktemp -d)
server_pid=
trap '[[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null; rm -rf -- "$work"' EXIT
sed 's/public\./tedarik./g' ../cloak.yaml > "$work/cloak.yaml"
python3 ../seed.py --sqlserver "$ROWS" > "$work/seed.sql"

export CLOAK_E2E_TOKEN=e2e-service-token-not-a-secret-0003
CLOAK_SERVER_TOKEN=$CLOAK_E2E_TOKEN "$CLOAK" serve --data-dir "$work/server" --listen 127.0.0.1:17373 2> "$work/server.log" &
server_pid=$!
WORK=$work python3 - <<'PY'
import json, os, time, urllib.error, urllib.parse, urllib.request
import pytds
E = os.environ
def db(name="master"):
    return pytds.connect(E["DB_HOST"], name, E["DB_USER"], E["DB_PASSWORD"], port=int(E["DB_PORT"]), autocommit=True)
with db() as c, c.cursor() as cur:
    for name in ("cloak_e2e_ms_prod", "cloak_e2e_ms_staging"):
        cur.execute(f"IF DB_ID('{name}') IS NOT NULL BEGIN ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {name}; END")
        cur.execute(f"CREATE DATABASE {name}")
schema = open("schema.sql").read().split("\nGO\n")
for name in ("cloak_e2e_ms_prod", "cloak_e2e_ms_staging"):
    with db(name) as c, c.cursor() as cur:
        for batch in schema:
            cur.execute(batch)
with db("cloak_e2e_ms_prod") as c, c.cursor() as cur:
    # One statement per batch: a single 100k-row script exhausts a small server.
    for statement in open(os.path.join(E["WORK"], "seed.sql"), encoding="utf-8").read().split(";\n"):
        if statement.strip():
            cur.execute(statement)

base = "http://127.0.0.1:17373/api"
def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json", "authorization": "Bearer " + E["CLOAK_E2E_TOKEN"]})
    with urllib.request.urlopen(req) as r:
        return json.load(r)
for _ in range(100):
    try: call("GET", "/info"); break
    except Exception: time.sleep(0.1)
def wait(run):
    for _ in range(3000):
        r = call("GET", f"/runs/{run}")
        if r["status"] != "running": return r
        time.sleep(0.2)
def q(name, sql):
    with db(name) as c, c.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall() if cur.description else []
one = lambda name, sql: q(name, sql)[0][0]
quote = lambda s: urllib.parse.quote(s, safe="")
url = lambda name: f"sqlserver://{quote(E['DB_USER'])}:{quote(E['DB_PASSWORD'])}@{E['DB_HOST']}:{E['DB_PORT']}/{name}"
test = call("POST", "/connections/test", {"url": url("cloak_e2e_ms_prod")})
src = call("POST", "/connections", {"name": "prod", "url": url("cloak_e2e_ms_prod")})["id"]
dst = call("POST", "/connections", {"name": "staging", "url": url("cloak_e2e_ms_staging")})["id"]
job = call("POST", "/jobs", {"name": "sqlserver", "source_id": src, "destination_id": dst, "schema_name": "tedarik",
           "policy": open(os.path.join(E["WORK"], "cloak.yaml")).read(),
           "options": {"truncate": True, "filters": {"tedarik.purchase_orders": "order_date < '2026-03-01'"}}})["id"]
plan = call("POST", f"/jobs/{job}/plan")
assert plan["ready"], plan

# Without snapshot isolation the run refuses to read production with locks.
r = wait(call("POST", f"/jobs/{job}/runs")["id"])
assert r["status"] == "failed" and "ALLOW_SNAPSHOT_ISOLATION" in r["error"], r
q("master", "ALTER DATABASE cloak_e2e_ms_prod SET ALLOW_SNAPSHOT_ISOLATION ON")

started = time.time()
r = wait(call("POST", f"/jobs/{job}/runs")["id"])
seconds = time.time() - started
assert r["status"] == "succeeded", (r, [e["message"] for e in call("GET", f"/runs/{r['id']}/events")])
P, S = "cloak_e2e_ms_prod", "cloak_e2e_ms_staging"
cond = "where order_date < '2026-03-01'"
assert one(S, "select count(*) from tedarik.purchase_orders") == one(P, f"select count(*) from tedarik.purchase_orders {cond}")
want = one(P, "select count(*) from tedarik.purchase_order_lines l join tedarik.purchase_orders o on o.po_no = l.po_no where o.order_date < '2026-03-01'")
assert one(S, "select count(*) from tedarik.purchase_order_lines") == want, "subset did not follow the foreign key"
prod_codes = {c for (c,) in q(P, "select supplier_code from tedarik.suppliers")}
stag_codes = [c for (c,) in q(S, "select supplier_code from tedarik.suppliers")]
assert len(stag_codes) == len(set(stag_codes)) == len(prod_codes) and set(stag_codes) == prod_codes
prod_po = {c for (c,) in q(P, f"select po_no from tedarik.purchase_orders {cond}")}
stag_po = {c for (c,) in q(S, "select po_no from tedarik.purchase_orders")}
assert len(stag_po) == len(prod_po) and len(stag_po & prod_po) < len(prod_po) / 10, "order numbers were not scrambled"
names = {n for (n,) in q(P, "select company_name from tedarik.suppliers")}
assert not names & {n for (n,) in q(S, "select company_name from tedarik.suppliers")}
ratios = lambda name: sorted(round(float(a) / float(b), 2) for a, b in q(name, "select list_price, unit_cost from tedarik.products"))
worst = max(abs(a - b) for a, b in zip(ratios(P), ratios(S)))
assert worst <= 0.011, f"margins drifted by {worst}"
leads = lambda name, c: sorted(d for (d,) in q(name, f"select datediff(day, order_date, delivery_date) from tedarik.purchase_orders {c}"))
assert leads(S, "") == leads(P, cond), "lead times changed"
assert one(S, "select count(*) from tedarik.contracts where loaded_at < dateadd(day, -1, sysutcdatetime())") == 0, "defaults were not filled"

# The destination must take what the policy writes; a refused run writes nothing.
before = one(S, "select count(*) from tedarik.purchase_order_lines")
q(S, "alter table tedarik.contracts add approved_by nvarchar(20) not null constraint tmp_default default 'x'")
q(S, "alter table tedarik.contracts drop constraint tmp_default")
p = call("POST", f"/jobs/{job}/plan")
assert [i["code"] for i in p["destination"]["issues"]] == ["destination_required_column_not_loaded"], p["destination"]
r2 = wait(call("POST", f"/jobs/{job}/runs")["id"])
assert r2["status"] == "failed" and "hedef şema" in r2["error"], r2
assert one(S, "select count(*) from tedarik.purchase_order_lines") == before
q(S, "alter table tedarik.contracts drop column approved_by")
assert 'class="verdict good"' in call("GET", f"/runs/{r['id']}/report")["html"]
# Synthetic data from the schema: the staging database is refilled with generated rows.
gjob = call("POST", "/jobs", {"name": "gen", "source_id": dst, "destination_id": dst, "schema_name": "tedarik",
            "policy": open(os.path.join(E["WORK"], "cloak.yaml")).read(),
            "options": {"truncate": True, "generate": {"default_rows": 200, "rows": {"tedarik.purchase_order_lines": 2000}}}})["id"]
g = wait(call("POST", f"/jobs/{gjob}/runs")["id"])
assert g["status"] == "succeeded", (g, [e["message"] for e in call("GET", f"/runs/{g['id']}/events")])
assert int(one(S, "select count(*) from tedarik.suppliers")) == 200 and int(one(S, "select count(*) from tedarik.purchase_order_lines")) == 2000
assert int(one(S, "select count(*) from tedarik.purchase_order_lines l left join tedarik.purchase_orders o on o.po_no = l.po_no where o.po_no is null")) == 0
assert int(one(S, "select count(distinct supplier_code) from tedarik.suppliers")) == 200
print(f"sqlserver: {test['server_version']}; {r['rows']} rows in {seconds:.1f}s; snapshot required, subset, bijective codes, margins, lead times, defaults, destination check, report and generation ok")
PY

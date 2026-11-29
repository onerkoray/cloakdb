#!/usr/bin/env bash
# End-to-end test of a server job between two MySQL or MariaDB databases.
# Needs mysql (client), python3 and a server reachable with
# DB_HOST, DB_PORT, DB_USER and DB_PASSWORD (allowed to create databases).
# Creates and drops cloak_e2e_my_* databases.
set -euo pipefail
cd "$(dirname "$0")"
CLOAK=${CLOAK:-cloak}
ROWS=${ROWS:-20000}
export DB_HOST=${DB_HOST:-127.0.0.1} DB_PORT=${DB_PORT:-3306} DB_USER=${DB_USER:-root} MYSQL_PWD=${DB_PASSWORD:-}
my() { mysql --protocol=tcp -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" "$@"; }
work=$(mktemp -d)
server_pid=
trap '[[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null; rm -rf -- "$work"' EXIT

for db in cloak_e2e_my_prod cloak_e2e_my_staging; do
  my -e "DROP DATABASE IF EXISTS $db; CREATE DATABASE $db CHARACTER SET utf8mb4"
  my "$db" < schema.sql
done
python3 ../seed.py "$ROWS" | my cloak_e2e_my_prod

export CLOAK_E2E_TOKEN=e2e-service-token-not-a-secret-0002
CLOAK_SERVER_TOKEN=$CLOAK_E2E_TOKEN "$CLOAK" serve --data-dir "$work/server" --listen 127.0.0.1:17272 2> "$work/server.log" &
server_pid=$!
python3 - <<'PY'
import json, os, subprocess, time, urllib.error, urllib.parse, urllib.request
base = "http://127.0.0.1:17272/api"
def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json", "authorization": "Bearer " + os.environ["CLOAK_E2E_TOKEN"]})
    with urllib.request.urlopen(req) as r:
        return json.load(r)
for _ in range(100):
    try: call("GET", "/info"); break
    except Exception: time.sleep(0.1)
def q(db, sql):
    out = subprocess.run(["mysql", "--protocol=tcp", "-h", os.environ["DB_HOST"], "-P", os.environ["DB_PORT"], "-u", os.environ["DB_USER"],
                          "-N", "-B", db, "-e", sql], check=True, capture_output=True, text=True).stdout
    return [line.split("\t") for line in out.splitlines()]
def wait(run):
    for _ in range(1500):
        r = call("GET", f"/runs/{run}")
        if r["status"] != "running": return r
        time.sleep(0.2)
pw = urllib.parse.quote(os.environ.get("MYSQL_PWD", ""), safe="")
url = lambda db: f"mysql://{os.environ['DB_USER']}:{pw}@{os.environ['DB_HOST']}:{os.environ['DB_PORT']}/{db}"
test = call("POST", "/connections/test", {"url": url("cloak_e2e_my_prod")})
src = call("POST", "/connections", {"name": "prod", "url": url("cloak_e2e_my_prod")})["id"]
dst = call("POST", "/connections", {"name": "staging", "url": url("cloak_e2e_my_staging")})["id"]
job = call("POST", "/jobs", {"name": "mysql", "source_id": src, "destination_id": dst, "schema_name": "public",
           "policy": open("../cloak.yaml").read(),
           "options": {"truncate": True, "filters": {"public.purchase_orders": "order_date < '2026-03-01'"}}})["id"]
plan = call("POST", f"/jobs/{job}/plan")
assert plan["ready"], plan
started = time.time()
r = wait(call("POST", f"/jobs/{job}/runs")["id"])
seconds = time.time() - started
assert r["status"] == "succeeded", (r, [e["message"] for e in call("GET", f"/runs/{r['id']}/events")])
P, S = "cloak_e2e_my_prod", "cloak_e2e_my_staging"
one = lambda db, sql: q(db, sql)[0][0]

# Subset along foreign keys.
assert one(S, "select count(*) from purchase_orders") == one(P, "select count(*) from purchase_orders where order_date < '2026-03-01'")
want = one(P, "select count(*) from purchase_order_lines l join purchase_orders o using (po_no) where o.order_date < '2026-03-01'")
assert one(S, "select count(*) from purchase_order_lines") == want, "subset did not follow the foreign key"
assert one(S, "select count(*) from purchase_order_lines l left join purchase_orders o using (po_no) where o.po_no is null") == "0"
# Bijective codes: the full SUP-000..999 space comes back, each code once, prefixes kept.
prod_codes = {c for (c,) in q(P, "select supplier_code from suppliers")}
stag_codes = [c for (c,) in q(S, "select supplier_code from suppliers")]
assert len(stag_codes) == len(set(stag_codes)) == len(prod_codes) and set(stag_codes) == prod_codes
assert one(S, "select count(*) from suppliers s join purchase_orders o using (supplier_code)") == one(S, "select count(*) from purchase_orders")
# No company name survives; margins kept per product (one factor per SKU).
names = {n for (n,) in q(P, "select company_name from suppliers")}
assert not names & {n for (n,) in q(S, "select company_name from suppliers")}
ratios = lambda db: sorted(round(float(a) / float(b), 2) for a, b in q(db, "select list_price, unit_cost from products"))
worst = max(abs(a - b) for a, b in zip(ratios(P), ratios(S)))
assert worst <= 0.011, f"margins drifted by {worst}"
# Lead times: order and delivery dates shift together per order.
leads = lambda db, cond: sorted(int(d) for (d,) in q(db, f"select datediff(delivery_date, order_date) from purchase_orders {cond}"))
assert leads(S, "") == leads(P, "where order_date < '2026-03-01'"), "lead times changed"
prod_po = {c for (c,) in q(P, "select po_no from purchase_orders where order_date < '2026-03-01'")}
stag_po = {c for (c,) in q(S, "select po_no from purchase_orders")}
assert len(stag_po) == len(prod_po) and len(stag_po & prod_po) < len(prod_po) / 10, "order numbers were not scrambled"
assert one(S, "select count(*) from contracts where loaded_at < now() - interval 1 day") == "0", "defaults were not filled"

# The destination must take what the policy writes; a refused run writes nothing.
before = one(S, "select count(*) from purchase_order_lines")
q(S, "alter table contracts add column approved_by varchar(20) not null")
p = call("POST", f"/jobs/{job}/plan")
assert [i["code"] for i in p["destination"]["issues"]] == ["destination_required_column_not_loaded"], p["destination"]
r2 = wait(call("POST", f"/jobs/{job}/runs")["id"])
assert r2["status"] == "failed" and "hedef şema" in r2["error"], r2
assert one(S, "select count(*) from purchase_order_lines") == before
q(S, "alter table contracts drop column approved_by")
rep = call("GET", f"/runs/{r['id']}/report")
assert 'class="verdict good"' in rep["html"]
# Synthetic data from the schema: the staging database is refilled with generated rows.
gjob = call("POST", "/jobs", {"name": "gen", "source_id": dst, "destination_id": dst, "schema_name": "public",
            "policy": open("../cloak.yaml").read(),
            "options": {"truncate": True, "generate": {"default_rows": 200, "rows": {"public.purchase_order_lines": 2000}}}})["id"]
g = wait(call("POST", f"/jobs/{gjob}/runs")["id"])
assert g["status"] == "succeeded", (g, [e["message"] for e in call("GET", f"/runs/{g['id']}/events")])
assert int(one(S, "select count(*) from suppliers")) == 200 and int(one(S, "select count(*) from purchase_order_lines")) == 2000
assert int(one(S, "select count(*) from purchase_order_lines l left join purchase_orders o on o.po_no = l.po_no where o.po_no is null")) == 0
assert int(one(S, "select count(distinct supplier_code) from suppliers")) == 200
print(f"mysql: {test['server_version']}; {r['rows']} rows in {seconds:.1f}s; subset, bijective codes, margins, defaults, destination check, report and generation ok")
PY

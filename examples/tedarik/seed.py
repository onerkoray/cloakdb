#!/usr/bin/env python3
"""Prints INSERT statements with the rows of source.sql, plus generated rows
on the pattern of scale.sql, for MySQL/MariaDB or SQL Server.

    python3 seed.py [ROWS] | mysql tedarik
    python3 seed.py --sqlserver [ROWS]       # tables in schema tedarik

ROWS (default 0) adds that many purchase orders, two lines each, ROWS/5
products, and fills supplier codes SUP-000..SUP-999. Synthetic data only.
"""
import pathlib
import sys

ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
SQLSERVER = "--sqlserver" in sys.argv
ROWS = int(ARGS[0]) if ARGS else 0
SOURCE = pathlib.Path(__file__).resolve().parent / "source.sql"


def unescape(field):
    if field == r"\N":
        return None
    out, i = [], 0
    while i < len(field):
        if field[i] == "\\" and i + 1 < len(field):
            out.append({"n": "\n", "t": "\t", "r": "\r"}.get(field[i + 1], field[i + 1]))
            i += 2
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def literal(value):
    if value is None:
        return "NULL"
    if SQLSERVER:
        return "N'" + value.replace("'", "''") + "'"
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def insert(table, columns, rows, batch=500):
    if SQLSERVER:
        table = f"tedarik.{table}"
    for i in range(0, len(rows), batch):
        values = ",\n".join("(" + ", ".join(literal(v) for v in row) + ")" for row in rows[i:i + batch])
        print(f"INSERT INTO {table} ({', '.join(columns)}) VALUES\n{values};")


def timestamp(value):
    # PostgreSQL timestamptz text (2026-01-05 10:00:00+00) to a MySQL literal.
    if value is None:
        return None
    for sep in ("+", "Z"):
        if sep in value[10:]:
            value = value[: 10 + value[10:].index(sep)]
    return value


print("BEGIN TRANSACTION;" if SQLSERVER else "SET NAMES utf8mb4; SET time_zone = '+00:00'; START TRANSACTION;")
seen_suppliers = set()
table, columns, rows = None, [], []
for line in SOURCE.read_text(encoding="utf-8").splitlines():
    if line.startswith("COPY public."):
        head = line[len("COPY public."):]
        table = head[: head.index(" ")]
        columns = [c.strip() for c in head[head.index("(") + 1: head.index(")")].split(",")]
        rows = []
    elif line == r"\." and table:
        stamps = [i for i, c in enumerate(columns) if c in ("created_at", "loaded_at")]
        rows = [[timestamp(v) if i in stamps else v for i, v in enumerate(r)] for r in rows]
        if table == "suppliers":
            seen_suppliers.update(r[0] for r in rows)
        insert(table, columns, rows)
        table = None
    elif table:
        rows.append([unescape(f) for f in line.split("\t")])

if ROWS:
    cities = ["Ankara", "İstanbul", "İzmir", "Bursa", "Konya"]
    segments = ["stratejik", "kritik", "rutin", "yedek"]
    insert("suppliers", ["supplier_code", "company_name", "city", "segment", "risk_score"],
           [[f"SUP-{n:03d}", f"Örnek Tedarikçi {n} A.Ş.", cities[n % 5], segments[n % 4], f"{(n % 1000) / 100:.2f}"]
            for n in range(1000) if f"SUP-{n:03d}" not in seen_suppliers])
    products = max(1, ROWS // 5)
    categories = ["hammadde", "sarf", "ambalaj"]
    rows = []
    for n in range(1, products + 1):
        cost = 10 + n % 900 + (n % 97) / 100
        rows.append([f"PRD-Z{n:06d}", f"Ürün {n}", categories[n % 3], f"{cost:.2f}", f"{cost * (1.2 + (n % 50) / 100):.2f}"])
    insert("products", ["sku", "product_name", "category", "unit_cost", "list_price"], rows)
    import datetime
    base = datetime.date(2026, 1, 1)
    rows, lines = [], []
    for n in range(1, ROWS + 1):
        order = base + datetime.timedelta(days=n % 300)
        delivery = order + datetime.timedelta(days=3 + n % 40)
        rows.append([f"PO-2026-{n:06d}", f"SUP-{n % 1000:03d}", order.isoformat(), delivery.isoformat(),
                     f"{1000 + n % 50000}.25", None if n % 3 == 0 else "otomatik sipariş"])
        for l in (1, 2):
            lines.append([f"PO-2026-{n:06d}", str(l), f"PRD-Z{1 + (n * l) % products:06d}", str(1 + n % 200), f"{50 + n % 400}.00"])
    insert("purchase_orders", ["po_no", "supplier_code", "order_date", "delivery_date", "total_amount", "notes"], rows)
    insert("purchase_order_lines", ["po_no", "line_no", "sku", "quantity", "unit_price"], lines)
print("COMMIT;")

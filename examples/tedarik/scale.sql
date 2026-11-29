-- Grows the synthetic supply-chain database for the end-to-end test.
-- Suppliers fill the whole SUP-000..SUP-999 code space, so the bijective
-- scramble is exercised on its complete 3-digit domain.
\set ON_ERROR_STOP on
\if :{?rows}
\else
  \set rows 50000
\endif
INSERT INTO public.suppliers (supplier_code, company_name, city, segment, risk_score)
SELECT format('SUP-%s', lpad(n::text, 3, '0')), format('Örnek Tedarikçi %s A.Ş.', n),
       (ARRAY['Ankara','İstanbul','İzmir','Bursa','Konya'])[1 + n % 5],
       (ARRAY['stratejik','kritik','rutin','yedek'])[1 + n % 4], (n % 1000) / 100.0
FROM generate_series(0, 999) AS n
WHERE NOT EXISTS (SELECT 1 FROM public.suppliers s WHERE s.supplier_code = format('SUP-%s', lpad(n::text, 3, '0')));
INSERT INTO public.products (sku, product_name, category, unit_cost, list_price)
SELECT format('PRD-Z%s', lpad(n::text, 6, '0')), format('Ürün %s', n), (ARRAY['hammadde','sarf','ambalaj'])[1 + n % 3],
       round((10 + n % 900)::numeric + (n % 97) / 100.0, 2), round(((10 + n % 900)::numeric + (n % 97) / 100.0) * (1.2 + (n % 50) / 100.0), 2)
FROM generate_series(1, :rows / 5) AS n;
INSERT INTO public.purchase_orders (po_no, supplier_code, order_date, delivery_date, total_amount, notes)
SELECT format('PO-2026-%s', lpad(n::text, 6, '0')), format('SUP-%s', lpad((n % 1000)::text, 3, '0')),
       date '2026-01-01' + (n % 300), date '2026-01-01' + (n % 300) + 3 + (n % 40), (1000 + n % 50000)::numeric + 0.25,
       CASE WHEN n % 3 = 0 THEN NULL ELSE 'otomatik sipariş' END
FROM generate_series(1, :rows) AS n;
INSERT INTO public.purchase_order_lines (po_no, line_no, sku, quantity, unit_price)
SELECT format('PO-2026-%s', lpad(n::text, 6, '0')), l, format('PRD-Z%s', lpad((1 + (n * l) % (:rows / 5))::text, 6, '0')), 1 + n % 200, 50.00 + n % 400
FROM generate_series(1, :rows) AS n, generate_series(1, 2) AS l;

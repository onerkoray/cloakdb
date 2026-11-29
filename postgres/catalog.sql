\set ON_ERROR_STOP on
-- Run with -X -At -v cloak_schema=public. This query reads catalog metadata only.
WITH tables AS (
    SELECT c.oid, n.nspname || '.' || c.relname AS name
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname = :'cloak_schema'
      AND c.relkind IN ('r', 'p') AND NOT c.relispartition
), columns AS (
    SELECT t.name AS table_name, a.attname AS name,
           jsonb_build_object(
               'nullable', NOT a.attnotnull,
               'generated', a.attgenerated <> '' OR a.attidentity <> '',
               'has_default', a.atthasdef OR a.attidentity <> '',
               'data_type', pg_catalog.format_type(a.atttypid, a.atttypmod),
               'text_capacity', CASE
                   WHEN a.atttypid = 'pg_catalog.text'::regtype THEN 2147483647
                   WHEN a.atttypid IN ('pg_catalog.varchar'::regtype, 'pg_catalog.bpchar'::regtype)
                       THEN CASE WHEN a.atttypmod = -1 THEN 2147483647 ELSE a.atttypmod - 4 END
               END
           ) AS metadata
    FROM tables AS t
    JOIN pg_catalog.pg_attribute AS a ON a.attrelid = t.oid
    WHERE a.attnum > 0 AND NOT a.attisdropped
), keys AS (
    SELECT t.name AS table_name, a.attname AS column_name,
           n.nspname || '.' || p.relname AS references_table, b.attname AS references_column
    FROM tables AS t
    JOIN pg_catalog.pg_constraint AS k ON k.conrelid = t.oid
    CROSS JOIN LATERAL pg_catalog.generate_subscripts(k.conkey, 1) AS i(pos)
    JOIN pg_catalog.pg_attribute AS a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[i.pos]
    JOIN pg_catalog.pg_class AS p ON p.oid = k.confrelid
    JOIN pg_catalog.pg_namespace AS n ON n.oid = p.relnamespace
    JOIN pg_catalog.pg_attribute AS b ON b.attrelid = k.confrelid AND b.attnum = k.confkey[i.pos]
    WHERE k.contype = 'f'
), primary_columns AS (
    SELECT t.name AS table_name, a.attname AS column_name, u.ord
    FROM tables AS t
    JOIN pg_catalog.pg_constraint AS k ON k.conrelid = t.oid AND k.contype = 'p'
    CROSS JOIN LATERAL unnest(k.conkey) WITH ORDINALITY AS u(attnum, ord)
    JOIN pg_catalog.pg_attribute AS a ON a.attrelid = t.oid AND a.attnum = u.attnum
)
SELECT jsonb_build_object(
    'version', 1,
    'tables', COALESCE((
        SELECT jsonb_object_agg(t.name, COALESCE((
            SELECT jsonb_object_agg(c.name, c.metadata) FROM columns AS c WHERE c.table_name = t.name
        ), '{}'::jsonb)) FROM tables AS t
    ), '{}'::jsonb),
    'foreign_keys', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'table', table_name, 'column', column_name,
            'references_table', references_table, 'references_column', references_column
        ) ORDER BY table_name, column_name, references_table, references_column)
        FROM keys
    ), '[]'::jsonb),
    'primary_keys', COALESCE((
        SELECT jsonb_object_agg(table_name, columns) FROM (
            SELECT table_name, jsonb_agg(column_name ORDER BY ord) AS columns
            FROM primary_columns GROUP BY table_name
        ) AS p
    ), '{}'::jsonb)
);

-- The synthetic supply-chain schema of ../source.sql for SQL Server 2019+,
-- in schema tedarik. Load it into the source and the destination database.
CREATE SCHEMA tedarik;
GO
CREATE TABLE tedarik.suppliers (
    supplier_code nvarchar(12) NOT NULL PRIMARY KEY,
    company_name nvarchar(120) NOT NULL,
    city nvarchar(40),
    segment nvarchar(20),
    risk_score decimal(5,2),
    created_at datetime2(0) NOT NULL CONSTRAINT suppliers_created_at DEFAULT sysutcdatetime()
);
CREATE TABLE tedarik.products (
    sku nvarchar(16) NOT NULL PRIMARY KEY,
    product_name nvarchar(120) NOT NULL,
    category nvarchar(40) NOT NULL,
    unit_cost decimal(12,2) NOT NULL,
    list_price decimal(12,2) NOT NULL
);
CREATE TABLE tedarik.purchase_orders (
    po_no nvarchar(20) NOT NULL PRIMARY KEY,
    supplier_code nvarchar(12) NOT NULL REFERENCES tedarik.suppliers (supplier_code),
    order_date date NOT NULL,
    delivery_date date NOT NULL,
    total_amount decimal(14,2) NOT NULL,
    notes nvarchar(max)
);
CREATE TABLE tedarik.purchase_order_lines (
    po_no nvarchar(20) NOT NULL REFERENCES tedarik.purchase_orders (po_no),
    line_no int NOT NULL,
    sku nvarchar(16) NOT NULL REFERENCES tedarik.products (sku),
    quantity int NOT NULL,
    unit_price decimal(12,2) NOT NULL,
    PRIMARY KEY (po_no, line_no)
);
CREATE TABLE tedarik.contracts (
    contract_no nvarchar(20) NOT NULL PRIMARY KEY,
    supplier_code nvarchar(12) NOT NULL REFERENCES tedarik.suppliers (supplier_code),
    start_date date NOT NULL,
    end_date date NOT NULL,
    annual_value decimal(14,2) NOT NULL,
    terms nvarchar(max),
    loaded_at datetime2(0) NOT NULL CONSTRAINT contracts_loaded_at DEFAULT sysutcdatetime()
);

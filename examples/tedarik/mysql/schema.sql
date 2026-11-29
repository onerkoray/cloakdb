-- The synthetic supply-chain schema of ../source.sql for MySQL 8 and
-- MariaDB 10.6+. Load it into the source and the destination database.
CREATE TABLE suppliers (
    supplier_code varchar(12) NOT NULL PRIMARY KEY,
    company_name varchar(120) NOT NULL,
    city varchar(40),
    segment varchar(20),
    risk_score decimal(5,2),
    created_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE products (
    sku varchar(16) NOT NULL PRIMARY KEY,
    product_name varchar(120) NOT NULL,
    category varchar(40) NOT NULL,
    unit_cost decimal(12,2) NOT NULL,
    list_price decimal(12,2) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE purchase_orders (
    po_no varchar(20) NOT NULL PRIMARY KEY,
    supplier_code varchar(12) NOT NULL,
    order_date date NOT NULL,
    delivery_date date NOT NULL,
    total_amount decimal(14,2) NOT NULL,
    notes text,
    CONSTRAINT purchase_orders_supplier_fkey FOREIGN KEY (supplier_code) REFERENCES suppliers (supplier_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE purchase_order_lines (
    po_no varchar(20) NOT NULL,
    line_no int NOT NULL,
    sku varchar(16) NOT NULL,
    quantity int NOT NULL,
    unit_price decimal(12,2) NOT NULL,
    PRIMARY KEY (po_no, line_no),
    CONSTRAINT purchase_order_lines_po_fkey FOREIGN KEY (po_no) REFERENCES purchase_orders (po_no),
    CONSTRAINT purchase_order_lines_sku_fkey FOREIGN KEY (sku) REFERENCES products (sku)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE contracts (
    contract_no varchar(20) NOT NULL PRIMARY KEY,
    supplier_code varchar(12) NOT NULL,
    start_date date NOT NULL,
    end_date date NOT NULL,
    annual_value decimal(14,2) NOT NULL,
    terms text,
    loaded_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT contracts_supplier_fkey FOREIGN KEY (supplier_code) REFERENCES suppliers (supplier_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Shivaizer ERP AI Copilot — MySQL 8 schema
-- Production topology: ONE database per client (tenant), plus a small
-- central identity database. The prototype mirrors this exactly with one
-- SQLite file per tenant (see backend/database.py); table/column names
-- are identical so queries port without change.
--
-- Run order:  mysql -u root -p < schema.sql && mysql -u root -p < seed_data.sql
-- (docker-compose.yml does this automatically on first start.)

-- ============================================================ identity DB
CREATE DATABASE IF NOT EXISTS shivaizer_identity
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE shivaizer_identity;

CREATE TABLE IF NOT EXISTS tenants (
  id          VARCHAR(64)  NOT NULL PRIMARY KEY,   -- e.g. 'acme'
  name        VARCHAR(200) NOT NULL,
  db_name     VARCHAR(128) NOT NULL,               -- e.g. 'shivaizer_acme'
  created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS users (
  id            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email         VARCHAR(200) NOT NULL UNIQUE,
  display_name  VARCHAR(200) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,  -- PBKDF2/BCrypt/Argon2, never plaintext
  tenant_id     VARCHAR(64)  NOT NULL,
  role          ENUM('admin','sales','purchase','viewer') NOT NULL,
  is_active     BOOLEAN NOT NULL DEFAULT TRUE,
  created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_users_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  INDEX idx_users_tenant_role (tenant_id, role)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
  id         BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  user_email VARCHAR(200),
  tenant_id  VARCHAR(64),
  role       VARCHAR(32),
  action     VARCHAR(64),     -- login | report | ask | record
  detail     VARCHAR(300),    -- tool name / question, truncated
  allowed    BOOLEAN NOT NULL,
  INDEX idx_audit_tenant_ts (tenant_id, ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS chat_messages (
  id         BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  user_email VARCHAR(200) NOT NULL,
  tenant_id  VARCHAR(64) NOT NULL,
  question   TEXT NOT NULL,
  answer     TEXT,
  tool       VARCHAR(64),
  INDEX idx_chat_user (tenant_id, user_email, ts)
) ENGINE=InnoDB;

-- ====================================================== per-tenant ERP DB
-- Repeat this block for every client database. A tenant's application
-- DB user is granted rights on ONLY that client's database, so even a
-- compromised query cannot reach another client's tables:
--   CREATE USER 'erp_acme_app'@'%' IDENTIFIED BY '...';
--   GRANT SELECT, INSERT, UPDATE, DELETE ON shivaizer_acme.* TO 'erp_acme_app'@'%';
-- The AI/reporting path should use a SELECT-only user:
--   CREATE USER 'erp_acme_ro'@'%' IDENTIFIED BY '...';
--   GRANT SELECT ON shivaizer_acme.* TO 'erp_acme_ro'@'%';

CREATE DATABASE IF NOT EXISTS shivaizer_acme
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE IF NOT EXISTS shivaizer_nova
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE IF NOT EXISTS shivaizer_zenith
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- Template applied to each tenant DB (shown for acme; nova is identical).
-- In production this DDL is run by the tenant-provisioning migration
-- (Flyway/Liquibase) against the new client's database.
USE shivaizer_acme;

CREATE TABLE IF NOT EXISTS customers (
  id    BIGINT NOT NULL PRIMARY KEY,
  name  VARCHAR(200) NOT NULL,
  city  VARCHAR(100),
  email VARCHAR(200),
  phone VARCHAR(32), address VARCHAR(300),
  is_active BOOLEAN NOT NULL DEFAULT TRUE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS vendors (
  id    BIGINT NOT NULL PRIMARY KEY,
  name  VARCHAR(200) NOT NULL,
  city  VARCHAR(100),
  email VARCHAR(200),
  phone VARCHAR(32), address VARCHAR(300), payment_terms VARCHAR(64),
  is_active BOOLEAN NOT NULL DEFAULT TRUE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS products (
  id            BIGINT NOT NULL PRIMARY KEY,
  sku           VARCHAR(64) NOT NULL UNIQUE,
  name          VARCHAR(200) NOT NULL,
  category      VARCHAR(100),
  selling_price DECIMAL(12,2) NOT NULL,
  cost_price    DECIMAL(12,2) NOT NULL,  -- admin/purchase visibility only (app-enforced)
  unit VARCHAR(16) NOT NULL DEFAULT 'pcs',
  tax_rate DECIMAL(5,2) NOT NULL DEFAULT 18,
  is_active BOOLEAN NOT NULL DEFAULT TRUE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS inventory (
  product_id    BIGINT NOT NULL PRIMARY KEY,
  warehouse     VARCHAR(100) NOT NULL,
  quantity      INT NOT NULL DEFAULT 0,
  reorder_level INT NOT NULL DEFAULT 0,
  CONSTRAINT fk_inventory_product FOREIGN KEY (product_id) REFERENCES products(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sales_orders (
  id          BIGINT NOT NULL PRIMARY KEY,
  customer_id BIGINT NOT NULL,
  order_date  DATE NOT NULL,
  status      VARCHAR(32) NOT NULL DEFAULT 'completed',
  total       DECIMAL(14,2) NOT NULL,
  cost_total  DECIMAL(14,2) NOT NULL,    -- admin visibility only (app-enforced)
  invoice_no VARCHAR(32), payment_status VARCHAR(16) NOT NULL DEFAULT 'paid',
  amount_paid DECIMAL(14,2) NOT NULL DEFAULT 0, due_date DATE,
  CONSTRAINT fk_sales_customer FOREIGN KEY (customer_id) REFERENCES customers(id),
  INDEX idx_sales_date_status (order_date, status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS purchase_orders (
  id         BIGINT NOT NULL PRIMARY KEY,
  vendor_id  BIGINT NOT NULL,
  order_date DATE NOT NULL,
  status     VARCHAR(32) NOT NULL DEFAULT 'received',
  total      DECIMAL(14,2) NOT NULL,
  expected_date DATE, payment_status VARCHAR(16) NOT NULL DEFAULT 'paid',
  amount_paid DECIMAL(14,2) NOT NULL DEFAULT 0,
  CONSTRAINT fk_purchase_vendor FOREIGN KEY (vendor_id) REFERENCES vendors(id),
  INDEX idx_purchase_date_status (order_date, status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sales_order_items (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  order_id BIGINT NOT NULL, product_id BIGINT NOT NULL,
  quantity INT NOT NULL, unit_price DECIMAL(12,2) NOT NULL,
  line_total DECIMAL(14,2) NOT NULL,
  CONSTRAINT fk_soi_order FOREIGN KEY (order_id) REFERENCES sales_orders(id),
  CONSTRAINT fk_soi_product FOREIGN KEY (product_id) REFERENCES products(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS purchase_order_items (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  order_id BIGINT NOT NULL, product_id BIGINT NOT NULL,
  quantity INT NOT NULL, unit_cost DECIMAL(12,2) NOT NULL,
  line_total DECIMAL(14,2) NOT NULL,
  CONSTRAINT fk_poi_order FOREIGN KEY (order_id) REFERENCES purchase_orders(id),
  CONSTRAINT fk_poi_product FOREIGN KEY (product_id) REFERENCES products(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS stock_movements (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  product_id BIGINT NOT NULL, change_qty INT NOT NULL,
  reason VARCHAR(200), reference VARCHAR(64),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_sm_product FOREIGN KEY (product_id) REFERENCES products(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS notifications (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(200) NOT NULL, detail TEXT,
  severity VARCHAR(16) NOT NULL DEFAULT 'info',
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS tenant_settings (
  `key` VARCHAR(64) NOT NULL PRIMARY KEY, value TEXT NOT NULL
) ENGINE=InnoDB;

-- Same tables for the other tenants.
USE shivaizer_nova;
CREATE TABLE IF NOT EXISTS customers LIKE shivaizer_acme.customers;
CREATE TABLE IF NOT EXISTS vendors LIKE shivaizer_acme.vendors;
CREATE TABLE IF NOT EXISTS products LIKE shivaizer_acme.products;
CREATE TABLE IF NOT EXISTS inventory LIKE shivaizer_acme.inventory;
CREATE TABLE IF NOT EXISTS sales_orders LIKE shivaizer_acme.sales_orders;
CREATE TABLE IF NOT EXISTS purchase_orders LIKE shivaizer_acme.purchase_orders;
CREATE TABLE IF NOT EXISTS sales_order_items LIKE shivaizer_acme.sales_order_items;
CREATE TABLE IF NOT EXISTS purchase_order_items LIKE shivaizer_acme.purchase_order_items;
CREATE TABLE IF NOT EXISTS stock_movements LIKE shivaizer_acme.stock_movements;
CREATE TABLE IF NOT EXISTS notifications LIKE shivaizer_acme.notifications;
CREATE TABLE IF NOT EXISTS tenant_settings LIKE shivaizer_acme.tenant_settings;

USE shivaizer_zenith;
CREATE TABLE IF NOT EXISTS customers LIKE shivaizer_acme.customers;
CREATE TABLE IF NOT EXISTS vendors LIKE shivaizer_acme.vendors;
CREATE TABLE IF NOT EXISTS products LIKE shivaizer_acme.products;
CREATE TABLE IF NOT EXISTS inventory LIKE shivaizer_acme.inventory;
CREATE TABLE IF NOT EXISTS sales_orders LIKE shivaizer_acme.sales_orders;
CREATE TABLE IF NOT EXISTS purchase_orders LIKE shivaizer_acme.purchase_orders;
CREATE TABLE IF NOT EXISTS sales_order_items LIKE shivaizer_acme.sales_order_items;
CREATE TABLE IF NOT EXISTS purchase_order_items LIKE shivaizer_acme.purchase_order_items;
CREATE TABLE IF NOT EXISTS stock_movements LIKE shivaizer_acme.stock_movements;
CREATE TABLE IF NOT EXISTS notifications LIKE shivaizer_acme.notifications;
CREATE TABLE IF NOT EXISTS tenant_settings LIKE shivaizer_acme.tenant_settings;

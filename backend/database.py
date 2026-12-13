"""Tenant database routing and synthetic seed data.

Production design (Shivaizer): one MySQL database per client.
Prototype mirror: one SQLite file per tenant plus a central identity DB.

    data/identity.db        tenants, users, audit_log   (central)
    data/tenant_acme.db     Acme Traders ERP data only
    data/tenant_nova.db     Nova Retail ERP data only

Isolation property: a request authenticated as Acme opens *only*
tenant_acme.db. There is no code path that opens another tenant's file,
and the file path is built from a server-side allowlist keyed by the
JWT tenant claim — never from user input. Record IDs also use disjoint
ranges per tenant (Acme 1xxx, Nova 2xxx) so a cross-tenant ID probe is
unambiguously "not found" rather than silently matching a local row.

schema.sql / seed_data.sql contain the equivalent MySQL 8 DDL and seed.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from .security import hash_password

# Server-side tenant registry. In production this maps tenant_id ->
# MySQL schema/connection pool, provisioned by an admin flow, never by
# end-user input.
TENANTS = {
    "acme": {"name": "Acme Traders", "db_file": "tenant_acme.db", "id_base": 1000},
    "nova": {"name": "Nova Retail", "db_file": "tenant_nova.db", "id_base": 2000},
    "zenith": {"name": "Zenith Wholesale", "db_file": "tenant_zenith.db", "id_base": 3000},
}

DEMO_PASSWORD = "Demo@123"

# (email, display name, tenant, role)
DEMO_USERS = [
    # Acme Traders
    ("admin@acme.example", "Asha Admin (Acme)", "acme", "admin"),
    ("manager@acme.example", "Manoj Manager (Acme)", "acme", "admin"),
    ("sales@acme.example", "Sam Sales (Acme)", "acme", "sales"),
    ("rahul.sales@acme.example", "Rahul Verma (Acme Sales)", "acme", "sales"),
    ("purchase@acme.example", "Priya Purchase (Acme)", "acme", "purchase"),
    ("sneha.purchase@acme.example", "Sneha Patil (Acme Purchase)", "acme", "purchase"),
    ("viewer@acme.example", "Vikram Viewer (Acme)", "acme", "viewer"),
    ("auditor@acme.example", "Anita Auditor (Acme)", "acme", "viewer"),
    # Nova Retail
    ("admin@nova.example", "Nina Admin (Nova)", "nova", "admin"),
    ("manager@nova.example", "Kiran Manager (Nova)", "nova", "admin"),
    ("sales@nova.example", "Neil Sales (Nova)", "nova", "sales"),
    ("divya.sales@nova.example", "Divya Nair (Nova Sales)", "nova", "sales"),
    ("purchase@nova.example", "Nora Purchase (Nova)", "nova", "purchase"),
    ("arun.purchase@nova.example", "Arun Kumar (Nova Purchase)", "nova", "purchase"),
    ("viewer@nova.example", "Nikhil Viewer (Nova)", "nova", "viewer"),
    ("auditor@nova.example", "Meera Auditor (Nova)", "nova", "viewer"),
    # Zenith Wholesale
    ("admin@zenith.example", "Zoya Admin (Zenith)", "zenith", "admin"),
    ("manager@zenith.example", "Farhan Manager (Zenith)", "zenith", "admin"),
    ("sales@zenith.example", "Kabir Sales (Zenith)", "zenith", "sales"),
    ("isha.sales@zenith.example", "Isha Shah (Zenith Sales)", "zenith", "sales"),
    ("purchase@zenith.example", "Rohan Purchase (Zenith)", "zenith", "purchase"),
    ("tara.purchase@zenith.example", "Tara Menon (Zenith Purchase)", "zenith", "purchase"),
    ("viewer@zenith.example", "Dev Viewer (Zenith)", "zenith", "viewer"),
    ("auditor@zenith.example", "Sara Auditor (Zenith)", "zenith", "viewer"),
]

TENANT_SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, city TEXT, email TEXT,
    phone TEXT, address TEXT, is_active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS vendors (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, city TEXT, email TEXT,
    phone TEXT, address TEXT, payment_terms TEXT,
    is_active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY, sku TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    category TEXT, selling_price REAL NOT NULL, cost_price REAL NOT NULL,
    unit TEXT NOT NULL DEFAULT 'pcs', tax_rate REAL NOT NULL DEFAULT 18,
    is_active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS inventory (
    product_id INTEGER PRIMARY KEY REFERENCES products(id),
    warehouse TEXT NOT NULL, quantity INTEGER NOT NULL,
    reorder_level INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sales_orders (
    id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
    order_date TEXT NOT NULL, status TEXT NOT NULL,
    total REAL NOT NULL, cost_total REAL NOT NULL,
    invoice_no TEXT, payment_status TEXT NOT NULL DEFAULT 'paid',
    amount_paid REAL NOT NULL DEFAULT 0, due_date TEXT);
CREATE TABLE IF NOT EXISTS purchase_orders (
    id INTEGER PRIMARY KEY, vendor_id INTEGER NOT NULL REFERENCES vendors(id),
    order_date TEXT NOT NULL, status TEXT NOT NULL, total REAL NOT NULL,
    expected_date TEXT, payment_status TEXT NOT NULL DEFAULT 'paid',
    amount_paid REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sales_order_items (
    id INTEGER PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES sales_orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL, unit_price REAL NOT NULL,
    line_total REAL NOT NULL);
CREATE TABLE IF NOT EXISTS purchase_order_items (
    id INTEGER PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES purchase_orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL, unit_cost REAL NOT NULL,
    line_total REAL NOT NULL);
CREATE TABLE IF NOT EXISTS stock_movements (
    id INTEGER PRIMARY KEY,
    product_id INTEGER NOT NULL REFERENCES products(id),
    change_qty INTEGER NOT NULL, reason TEXT, reference TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, detail TEXT,
    severity TEXT NOT NULL DEFAULT 'info',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS tenant_settings (
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

IDENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL, password_hash TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id), role TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL DEFAULT (datetime('now')),
    user_email TEXT, tenant_id TEXT, role TEXT, action TEXT,
    detail TEXT, allowed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL DEFAULT (datetime('now')),
    user_email TEXT NOT NULL, tenant_id TEXT NOT NULL,
    question TEXT NOT NULL, answer TEXT, tool TEXT);
"""

# Synthetic data. Names/amounts are deliberately distinct per tenant so
# any cross-tenant leak is obvious in tests and in a manual demo.
_SEED = {
    "acme": {
        "customers": [
            ("Acme Customer Alpha Mart", "Pune"), ("Acme Customer Beta Stores", "Mumbai"),
            ("Acme Customer City Bazaar", "Delhi"), ("Acme Customer Delta Retail", "Jaipur"),
            ("Acme Customer Evergreen Traders", "Surat"), ("Acme Customer FreshKart", "Indore"),
        ],
        "vendors": [
            ("Acme Vendor SteelWorks", "Pune"), ("Acme Vendor PackPro", "Nashik"),
            ("Acme Vendor ElectroSupply", "Mumbai"), ("Acme Vendor AgriSource", "Nagpur"),
            ("Acme Vendor TextileHub", "Surat"),
        ],
        "products": [  # sku, name, category, selling, cost, qty, reorder
            ("ACM-001", "Acme Steel Bottle 1L", "Kitchen", 499, 310, 240, 50),
            ("ACM-002", "Acme Cotton T-Shirt", "Apparel", 799, 420, 18, 40),
            ("ACM-003", "Acme LED Desk Lamp", "Electronics", 1299, 760, 95, 30),
            ("ACM-004", "Acme Organic Rice 5kg", "Grocery", 649, 480, 12, 60),
            ("ACM-005", "Acme Wireless Mouse", "Electronics", 999, 540, 160, 40),
            ("ACM-006", "Acme Yoga Mat", "Fitness", 899, 430, 8, 25),
            ("ACM-007", "Acme Ceramic Dinner Set", "Kitchen", 2499, 1500, 44, 20),
            ("ACM-008", "Acme Travel Backpack", "Accessories", 1799, 950, 73, 30),
        ],
        "sales": [  # customer idx, date, total, cost
            (0, "2026-11-03", 48250, 30100), (1, "2026-11-07", 31900, 19800),
            (2, "2026-11-11", 66400, 41200), (0, "2026-11-15", 27150, 16900),
            (3, "2026-11-19", 19800, 12100), (4, "2026-11-23", 54300, 33800),
            (5, "2026-11-27", 22600, 14050), (2, "2026-12-01", 58900, 36600),
            (1, "2026-12-04", 36400, 22600), (3, "2026-12-07", 24750, 15300),
            (0, "2026-12-09", 51200, 31800), (4, "2026-12-11", 41850, 26000),
        ],
        "purchases": [  # vendor idx, date, total
            (0, "2026-11-02", 88400), (1, "2026-11-06", 34200),
            (2, "2026-11-10", 61750), (3, "2026-11-14", 42900),
            (4, "2026-11-18", 51600), (0, "2026-11-22", 79300),
            (2, "2026-11-26", 55400), (1, "2026-11-30", 28750),
            (3, "2026-12-05", 47300), (4, "2026-12-10", 60200),
        ],
    },
    "nova": {
        "customers": [
            ("Nova Customer Orbit Mall", "Bengaluru"), ("Nova Customer Pixel Plaza", "Hyderabad"),
            ("Nova Customer Quantum Stores", "Chennai"), ("Nova Customer RiverSide Retail", "Kochi"),
            ("Nova Customer Skyline Mart", "Mysuru"), ("Nova Customer UrbanNest", "Coimbatore"),
        ],
        "vendors": [
            ("Nova Vendor CircuitCore", "Bengaluru"), ("Nova Vendor FreshFarms", "Hosur"),
            ("Nova Vendor StyleThread", "Tiruppur"), ("Nova Vendor HomeCraft", "Chennai"),
            ("Nova Vendor FitGear", "Hyderabad"),
        ],
        "products": [
            ("NOV-001", "Nova Bluetooth Speaker", "Electronics", 1999, 1150, 130, 35),
            ("NOV-002", "Nova Linen Shirt", "Apparel", 1499, 820, 9, 30),
            ("NOV-003", "Nova Air Fryer 4L", "Kitchen", 5999, 3900, 57, 20),
            ("NOV-004", "Nova Cold Brew Coffee 500g", "Grocery", 549, 330, 210, 60),
            ("NOV-005", "Nova Smart Watch Band", "Accessories", 699, 290, 15, 45),
            ("NOV-006", "Nova Resistance Bands Set", "Fitness", 599, 260, 88, 30),
            ("NOV-007", "Nova Bamboo Bed Sheet", "Home", 1299, 700, 6, 25),
            ("NOV-008", "Nova Mechanical Keyboard", "Electronics", 3499, 2100, 64, 25),
        ],
        "sales": [
            (0, "2026-11-04", 91300, 55200), (1, "2026-11-08", 44750, 27100),
            (2, "2026-11-12", 72800, 44100), (3, "2026-11-16", 38600, 23300),
            (0, "2026-11-20", 104500, 63200), (4, "2026-11-24", 29900, 18100),
            (5, "2026-11-28", 51300, 31000), (2, "2026-12-02", 68900, 41700),
            (1, "2026-12-05", 47250, 28600), (3, "2026-12-08", 33400, 20200),
            (0, "2026-12-10", 96700, 58500), (5, "2026-12-11", 42600, 25800),
        ],
        "purchases": [
            (0, "2026-11-03", 112600), (1, "2026-11-07", 38900),
            (2, "2026-11-11", 67400), (3, "2026-11-15", 49800),
            (4, "2026-11-19", 36500), (0, "2026-11-23", 98400),
            (2, "2026-11-27", 71200), (1, "2026-12-01", 41300),
            (3, "2026-12-06", 53900), (4, "2026-12-10", 44700),
        ],
    },
    "zenith": {
        "customers": [
            ("Zenith Customer Apex Distributors", "Ahmedabad"),
            ("Zenith Customer BridgePoint Stores", "Vadodara"),
            ("Zenith Customer Crown Wholesale", "Rajkot"),
            ("Zenith Customer Diamond Mart", "Surat"),
            ("Zenith Customer Elite Traders", "Gandhinagar"),
            ("Zenith Customer Falcon Retail", "Bhavnagar"),
        ],
        "vendors": [
            ("Zenith Vendor PrimeGoods", "Ahmedabad"),
            ("Zenith Vendor BulkSource", "Rajkot"),
            ("Zenith Vendor TradeLine", "Vadodara"),
            ("Zenith Vendor MegaSupply", "Surat"),
            ("Zenith Vendor ValueChain", "Morbi"),
        ],
        "products": [
            ("ZEN-001", "Zenith Bulk Rice Bag 25kg", "Grocery", 1899, 1420, 320, 80),
            ("ZEN-002", "Zenith Cooking Oil Tin 15L", "Grocery", 2199, 1680, 14, 40),
            ("ZEN-003", "Zenith Office Chair", "Furniture", 6499, 4100, 46, 15),
            ("ZEN-004", "Zenith Ceiling Fan", "Electronics", 3299, 2150, 88, 30),
            ("ZEN-005", "Zenith Cotton Bedsheet Set", "Home", 1199, 680, 11, 35),
            ("ZEN-006", "Zenith Steel Almirah", "Furniture", 12499, 8600, 19, 8),
            ("ZEN-007", "Zenith Detergent Powder 5kg", "Home Care", 749, 470, 260, 70),
            ("ZEN-008", "Zenith LED Bulb Pack of 10", "Electronics", 899, 520, 175, 50),
        ],
        "sales": [
            (0, "2026-11-02", 126400, 91200), (1, "2026-11-06", 58300, 42100),
            (2, "2026-11-10", 94750, 68400), (3, "2026-11-14", 41200, 29800),
            (0, "2026-11-18", 138900, 100300), (4, "2026-11-22", 66700, 48100),
            (5, "2026-11-26", 38450, 27700), (2, "2026-11-30", 102300, 73800),
            (1, "2026-12-03", 52900, 38200), (3, "2026-12-06", 47600, 34300),
            (0, "2026-12-09", 119800, 86500), (4, "2026-12-11", 71300, 51400),
        ],
        "purchases": [
            (0, "2026-11-01", 154200), (1, "2026-11-05", 68300),
            (2, "2026-11-09", 92750), (3, "2026-11-13", 54100),
            (4, "2026-11-17", 79600), (0, "2026-11-21", 141800),
            (2, "2026-11-25", 88400), (1, "2026-11-29", 47950),
            (3, "2026-12-04", 62300), (4, "2026-12-09", 71600),
        ],
    },
}


class Database:
    """Opens identity/tenant DBs under one data directory, seeding on
    first use. Tenant file selection is allowlist-only (see module doc)."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._initialise()

    def _connect(self, filename: str) -> sqlite3.Connection:
        conn = sqlite3.connect(self.data_dir / filename)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def identity(self) -> sqlite3.Connection:
        return self._connect("identity.db")

    def tenant(self, tenant_id: str) -> sqlite3.Connection:
        # KeyError here is a programming error, not user input: callers
        # pass only the verified JWT tenant claim, already allowlisted.
        return self._connect(TENANTS[tenant_id]["db_file"])

    # -------------------------------------------------------------- seeding
    def _initialise(self) -> None:
        with self.identity() as conn:
            conn.executescript(IDENTITY_SCHEMA)
            for tenant_id, meta in TENANTS.items():
                conn.execute("INSERT OR IGNORE INTO tenants VALUES (?, ?)",
                             (tenant_id, meta["name"]))
            password_hash = hash_password(DEMO_PASSWORD)
            conn.executemany(
                "INSERT OR IGNORE INTO users"
                " (email, display_name, password_hash, tenant_id, role)"
                " VALUES (?, ?, ?, ?, ?)",
                [(e, n, password_hash, t, r) for e, n, t, r in DEMO_USERS],
            )
        with self.identity() as conn:
            self._add_missing_columns(conn, "users", {
                "is_active": "INTEGER NOT NULL DEFAULT 1",
                "created_at": "TEXT NOT NULL DEFAULT '2026-01-01 00:00:00'"})
            conn.execute("UPDATE users SET created_at = datetime('now')"
                         " WHERE created_at = '2026-01-01 00:00:00'")
            conn.executescript(
                "CREATE TABLE IF NOT EXISTS chat_messages ("
                " id INTEGER PRIMARY KEY, ts TEXT NOT NULL DEFAULT (datetime('now')),"
                " user_email TEXT NOT NULL, tenant_id TEXT NOT NULL,"
                " question TEXT NOT NULL, answer TEXT, tool TEXT);")
        for tenant_id in TENANTS:
            self._seed_tenant(tenant_id)
            self._migrate_and_expand(tenant_id)

    def _seed_tenant(self, tenant_id: str) -> None:
        seed = _SEED[tenant_id]
        base = TENANTS[tenant_id]["id_base"]
        with self.tenant(tenant_id) as conn:
            conn.executescript(TENANT_SCHEMA)
            if conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]:
                return
            conn.executemany(
                "INSERT INTO customers (id,name,city,email) VALUES (?, ?, ?, ?)",
                [(base + 1 + i, name, city, f"customer{i+1}@{tenant_id}.example")
                 for i, (name, city) in enumerate(seed["customers"])],
            )
            conn.executemany(
                "INSERT INTO vendors (id,name,city,email) VALUES (?, ?, ?, ?)",
                [(base + 101 + i, name, city, f"vendor{i+1}@{tenant_id}.example")
                 for i, (name, city) in enumerate(seed["vendors"])],
            )
            conn.executemany(
                "INSERT INTO products (id,sku,name,category,selling_price,cost_price) VALUES (?, ?, ?, ?, ?, ?)",
                [(base + 201 + i, sku, name, cat, sell, cost)
                 for i, (sku, name, cat, sell, cost, _q, _r) in enumerate(seed["products"])],
            )
            conn.executemany(
                "INSERT INTO inventory VALUES (?, ?, ?, ?)",
                [(base + 201 + i, "Main Warehouse", qty, reorder)
                 for i, (*_rest, qty, reorder) in enumerate(seed["products"])],
            )
            conn.executemany(
                "INSERT INTO sales_orders (id,customer_id,order_date,status,total,cost_total) VALUES (?, ?, ?, 'completed', ?, ?)",
                [(base + 301 + i, base + 1 + cust, date, total, cost)
                 for i, (cust, date, total, cost) in enumerate(seed["sales"])],
            )
            conn.executemany(
                "INSERT INTO purchase_orders (id,vendor_id,order_date,status,total) VALUES (?, ?, ?, 'received', ?)",
                [(base + 401 + i, base + 101 + vend, date, total)
                 for i, (vend, date, total) in enumerate(seed["purchases"])],
            )

    # ---------------------------------------------------------------- audit
    def audit(self, email: str, tenant_id: str, role: str,
              action: str, detail: str, allowed: bool) -> None:
        with self.identity() as conn:
            conn.execute(
                "INSERT INTO audit_log (user_email, tenant_id, role, action, detail, allowed)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (email, tenant_id, role, action, detail[:300], int(allowed)),
            )


    # ------------------------------------------------- migration/expansion
    @staticmethod
    def _add_missing_columns(conn, table: str, columns: dict) -> None:
        existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns.items():
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")

    def _migrate_and_expand(self, tenant_id: str) -> None:
        """Bring older prototype DBs up to the full schema and enrich the
        synthetic dataset (more entities/orders, items, payments, stock
        movements, notifications, settings). Idempotent."""
        base = TENANTS[tenant_id]["id_base"]
        mult = 1.0 if tenant_id == "acme" else 1.35
        label = "Acme" if tenant_id == "acme" else "Nova"
        with self.tenant(tenant_id) as conn:
            conn.executescript(TENANT_SCHEMA)
            self._add_missing_columns(conn, "customers", {
                "phone": "TEXT", "address": "TEXT",
                "is_active": "INTEGER NOT NULL DEFAULT 1"})
            self._add_missing_columns(conn, "vendors", {
                "phone": "TEXT", "address": "TEXT", "payment_terms": "TEXT",
                "is_active": "INTEGER NOT NULL DEFAULT 1"})
            self._add_missing_columns(conn, "products", {
                "unit": "TEXT NOT NULL DEFAULT 'pcs'",
                "tax_rate": "REAL NOT NULL DEFAULT 18",
                "is_active": "INTEGER NOT NULL DEFAULT 1"})
            self._add_missing_columns(conn, "sales_orders", {
                "invoice_no": "TEXT",
                "payment_status": "TEXT NOT NULL DEFAULT 'paid'",
                "amount_paid": "REAL NOT NULL DEFAULT 0", "due_date": "TEXT"})
            self._add_missing_columns(conn, "purchase_orders", {
                "expected_date": "TEXT",
                "payment_status": "TEXT NOT NULL DEFAULT 'paid'",
                "amount_paid": "REAL NOT NULL DEFAULT 0"})
            # Backfill invoice numbers / payments for prototype-era rows.
            conn.execute("UPDATE sales_orders SET invoice_no = 'INV-' || id"
                         " WHERE invoice_no IS NULL")
            conn.execute("UPDATE sales_orders SET amount_paid = total"
                         " WHERE amount_paid = 0 AND payment_status = 'paid'")
            conn.execute("UPDATE purchase_orders SET amount_paid = total"
                         " WHERE amount_paid = 0 AND payment_status = 'paid'")
            for key, value in [("company_name", TENANTS[tenant_id]["name"]),
                               ("currency", "INR"), ("low_stock_alerts", "true"),
                               ("ai_enabled", "true")]:
                conn.execute("INSERT OR IGNORE INTO tenant_settings VALUES (?, ?)",
                             (key, value))
            if conn.execute("SELECT COUNT(*) FROM sales_orders").fetchone()[0] >= 36:
                self._expand_phase2(tenant_id, conn)
                return
            cities = ["Pune", "Mumbai", "Delhi", "Jaipur", "Surat", "Indore"]
            for i in range(6):
                conn.execute(
                    "INSERT OR IGNORE INTO customers"
                    " (id,name,city,email,phone,address) VALUES (?,?,?,?,?,?)",
                    (base + 11 + i, f"{label} Customer Extra {i+1} Traders",
                     cities[i], f"extra{i+1}@{tenant_id}.example",
                     f"+91 98{100+i}0{200+i}0", f"{10+i} Market Road"))
                conn.execute(
                    "INSERT OR IGNORE INTO vendors"
                    " (id,name,city,email,phone,address,payment_terms)"
                    " VALUES (?,?,?,?,?,?,?)",
                    (base + 111 + i, f"{label} Vendor Extra {i+1} Supplies",
                     cities[(i + 2) % 6], f"vextra{i+1}@{tenant_id}.example",
                     f"+91 97{100+i}0{300+i}0", f"{20+i} Industrial Estate",
                     "Net 30"))
            cats = ["Kitchen", "Apparel", "Electronics", "Grocery",
                    "Fitness", "Home", "Accessories", "Office"]
            for i in range(8):
                sell = round((350 + i * 275) * mult)
                conn.execute(
                    "INSERT OR IGNORE INTO products"
                    " (id,sku,name,category,selling_price,cost_price)"
                    " VALUES (?,?,?,?,?,?)",
                    (base + 211 + i, f"{label[:3].upper()}-1{i:02d}",
                     f"{label} Extended Product {i+1}", cats[i], sell,
                     round(sell * 0.62)))
                conn.execute(
                    "INSERT OR IGNORE INTO inventory VALUES (?, 'Main Warehouse', ?, ?)",
                    (base + 211 + i, 15 + i * 17, 25))
            # 24 more sales + 20 more purchases spread Aug-Dec 2026,
            # each with 2 line items whose totals sum to the order total.
            products = conn.execute(
                "SELECT id, selling_price, cost_price FROM products ORDER BY id"
            ).fetchall()
            for i in range(24):
                month = 8 + (i % 5)
                date = f"2026-{month:02d}-{(i % 27) + 1:02d}"
                p1, p2 = products[i % len(products)], products[(i + 5) % len(products)]
                q1, q2 = 4 + (i % 9), 2 + (i % 6)
                total = round(q1 * p1[1] + q2 * p2[1])
                cost = round(q1 * p1[2] + q2 * p2[2])
                oid = base + 321 + i
                paid = total if i % 4 else round(total * 0.5)
                conn.execute(
                    "INSERT OR IGNORE INTO sales_orders"
                    " (id,customer_id,order_date,status,total,cost_total,"
                    "  invoice_no,payment_status,amount_paid)"
                    " VALUES (?,?,?,'completed',?,?,?,?,?)",
                    (oid, base + 1 + (i % 12) if i % 12 < 6 else base + 11 + (i % 6),
                     date, total, cost, f"INV-{oid}",
                     "paid" if paid >= total else "partial", paid))
                for j, (prod, qty) in enumerate([(p1, q1), (p2, q2)]):
                    conn.execute(
                        "INSERT OR IGNORE INTO sales_order_items VALUES (?,?,?,?,?,?)",
                        (base + 501 + i * 2 + j, oid, prod[0], qty, prod[1],
                         round(qty * prod[1])))
            for i in range(20):
                month = 8 + (i % 5)
                date = f"2026-{month:02d}-{(i % 25) + 1:02d}"
                p1, p2 = products[(i + 3) % len(products)], products[(i + 8) % len(products)]
                q1, q2 = 10 + (i % 15), 5 + (i % 10)
                total = round(q1 * p1[2] + q2 * p2[2])
                oid = base + 421 + i
                paid = total if i % 3 else round(total * 0.6)
                conn.execute(
                    "INSERT OR IGNORE INTO purchase_orders"
                    " (id,vendor_id,order_date,status,total,expected_date,"
                    "  payment_status,amount_paid)"
                    " VALUES (?,?,?,'received',?,?,?,?)",
                    (oid, base + 101 + (i % 6) if i % 6 < 5 else base + 111,
                     date, total, date,
                     "paid" if paid >= total else "partial", paid))
                for j, (prod, qty) in enumerate([(p1, q1), (p2, q2)]):
                    conn.execute(
                        "INSERT OR IGNORE INTO purchase_order_items VALUES (?,?,?,?,?,?)",
                        (base + 601 + i * 2 + j, oid, prod[0], qty, prod[2],
                         round(qty * prod[2])))
            # Line items for prototype-era orders (single summary line).
            for row in conn.execute(
                    "SELECT s.id, s.total FROM sales_orders s WHERE NOT EXISTS"
                    " (SELECT 1 FROM sales_order_items i WHERE i.order_id = s.id)"
            ).fetchall():
                conn.execute(
                    "INSERT INTO sales_order_items VALUES (?,?,?,?,?,?)",
                    (base + 701 + (row[0] % 100), row[0], products[0][0], 1,
                     row[1], row[1]))
            for row in conn.execute(
                    "SELECT p.id, p.total FROM purchase_orders p WHERE NOT EXISTS"
                    " (SELECT 1 FROM purchase_order_items i WHERE i.order_id = p.id)"
            ).fetchall():
                conn.execute(
                    "INSERT INTO purchase_order_items VALUES (?,?,?,?,?,?)",
                    (base + 801 + (row[0] % 100), row[0], products[0][0], 1,
                     row[1], row[1]))
            for row in conn.execute(
                    "SELECT p.name, i.quantity, i.reorder_level FROM inventory i"
                    " JOIN products p ON p.id = i.product_id"
                    " WHERE i.quantity <= i.reorder_level").fetchall():
                conn.execute(
                    "INSERT INTO notifications (title, detail, severity)"
                    " VALUES ('Low stock alert', ?, 'warning')",
                    (f"{row[0]} has {row[1]} units left (reorder at {row[2]})",))
            for row in conn.execute(
                    "SELECT product_id, quantity FROM inventory").fetchall():
                conn.execute(
                    "INSERT INTO stock_movements"
                    " (product_id, change_qty, reason, reference)"
                    " VALUES (?, ?, 'Opening stock', 'SEED')", (row[0], row[1]))
            self._expand_phase2(tenant_id, conn)

    def _expand_phase2(self, tenant_id: str, conn) -> None:
        """Second wave of demo data: +12 customers, +12 vendors,
        +16 products, +36 sales orders, +30 purchase orders per tenant
        (totals: 24 customers, 23 vendors, 32 products, 72 sales,
        60 purchases). Idempotent via count check + INSERT OR IGNORE."""
        base = TENANTS[tenant_id]["id_base"]
        mult = {"acme": 1.0, "nova": 1.35, "zenith": 1.6}[tenant_id]
        label = {"acme": "Acme", "nova": "Nova", "zenith": "Zenith"}[tenant_id]
        if True:  # reuse caller's connection/transaction
            if conn.execute("SELECT COUNT(*) FROM sales_orders").fetchone()[0] >= 72:
                return
            cities = ["Pune", "Mumbai", "Delhi", "Jaipur", "Surat", "Indore",
                      "Nagpur", "Lucknow", "Patna", "Bhopal", "Kochi", "Mysuru"]
            biz = ["General Store", "Super Mart", "Trading Co", "Retail Hub",
                   "Wholesale Point", "Provision Store", "Mega Bazaar",
                   "City Center", "Daily Needs", "Family Store",
                   "Value Mart", "Grand Bazaar"]
            for i in range(12):
                conn.execute(
                    "INSERT OR IGNORE INTO customers"
                    " (id,name,city,email,phone,address) VALUES (?,?,?,?,?,?)",
                    (base + 31 + i, f"{label} Customer {biz[i]} {i+1}",
                     cities[i], f"cust{i+13}@{tenant_id}.example",
                     f"+91 96{100+i}0{400+i}0", f"{30+i} Station Road"))
                conn.execute(
                    "INSERT OR IGNORE INTO vendors"
                    " (id,name,city,email,phone,address,payment_terms)"
                    " VALUES (?,?,?,?,?,?,?)",
                    (base + 131 + i, f"{label} Vendor SupplyLine {i+1}",
                     cities[(i + 4) % 12], f"vend{i+13}@{tenant_id}.example",
                     f"+91 95{100+i}0{500+i}0", f"{40+i} MIDC Area",
                     ["Net 15", "Net 30", "Net 45"][i % 3]))
            cats = ["Kitchen", "Apparel", "Electronics", "Grocery", "Fitness",
                    "Home", "Accessories", "Office", "Furniture", "Home Care"]
            for i in range(16):
                sell = round((299 + i * 187) * mult)
                conn.execute(
                    "INSERT OR IGNORE INTO products"
                    " (id,sku,name,category,selling_price,cost_price)"
                    " VALUES (?,?,?,?,?,?)",
                    (base + 231 + i, f"{label[:3].upper()}-2{i:02d}",
                     f"{label} Catalogue Item {i+1}", cats[i % len(cats)],
                     sell, round(sell * 0.6)))
                conn.execute(
                    "INSERT OR IGNORE INTO inventory VALUES (?, 'Main Warehouse', ?, ?)",
                    (base + 231 + i, 9 + (i * 23) % 180, 20 + (i % 4) * 10))
            products = conn.execute(
                "SELECT id, selling_price, cost_price FROM products ORDER BY id"
            ).fetchall()
            customer_ids = [r[0] for r in conn.execute(
                "SELECT id FROM customers ORDER BY id").fetchall()]
            vendor_ids = [r[0] for r in conn.execute(
                "SELECT id FROM vendors ORDER BY id").fetchall()]
            for i in range(36):
                month = 6 + (i % 7)  # Jun-Dec 2026
                date = f"2026-{month:02d}-{(i % 27) + 1:02d}"
                p1 = products[(i * 3) % len(products)]
                p2 = products[(i * 3 + 7) % len(products)]
                q1, q2 = 3 + (i % 11), 2 + (i % 7)
                total = round(q1 * p1[1] + q2 * p2[1])
                cost = round(q1 * p1[2] + q2 * p2[2])
                oid = base + 361 + i
                paid = total if i % 5 else round(total * 0.4)
                conn.execute(
                    "INSERT OR IGNORE INTO sales_orders"
                    " (id,customer_id,order_date,status,total,cost_total,"
                    "  invoice_no,payment_status,amount_paid)"
                    " VALUES (?,?,?,'completed',?,?,?,?,?)",
                    (oid, customer_ids[i % len(customer_ids)], date, total,
                     cost, f"INV-{oid}",
                     "paid" if paid >= total else "partial", paid))
                for prod, qty in [(p1, q1), (p2, q2)]:
                    conn.execute(
                        "INSERT INTO sales_order_items"
                        " (order_id,product_id,quantity,unit_price,line_total)"
                        " VALUES (?,?,?,?,?)",
                        (oid, prod[0], qty, prod[1], round(qty * prod[1])))
            for i in range(30):
                month = 6 + (i % 7)
                date = f"2026-{month:02d}-{(i % 25) + 1:02d}"
                p1 = products[(i * 4 + 2) % len(products)]
                p2 = products[(i * 4 + 11) % len(products)]
                q1, q2 = 8 + (i % 17), 4 + (i % 9)
                total = round(q1 * p1[2] + q2 * p2[2])
                oid = base + 441 + i
                paid = total if i % 4 else round(total * 0.5)
                conn.execute(
                    "INSERT OR IGNORE INTO purchase_orders"
                    " (id,vendor_id,order_date,status,total,expected_date,"
                    "  payment_status,amount_paid)"
                    " VALUES (?,?,?,'received',?,?,?,?)",
                    (oid, vendor_ids[i % len(vendor_ids)], date, total, date,
                     "paid" if paid >= total else "partial", paid))
                for prod, qty in [(p1, q1), (p2, q2)]:
                    conn.execute(
                        "INSERT INTO purchase_order_items"
                        " (order_id,product_id,quantity,unit_cost,line_total)"
                        " VALUES (?,?,?,?,?)",
                        (oid, prod[0], qty, prod[2], round(qty * prod[2])))
            for row in conn.execute(
                    "SELECT p.name, i.quantity, i.reorder_level FROM inventory i"
                    " JOIN products p ON p.id = i.product_id"
                    " WHERE i.quantity <= i.reorder_level").fetchall():
                conn.execute(
                    "INSERT INTO notifications (title, detail, severity)"
                    " VALUES ('Low stock alert', ?, 'warning')",
                    (f"{row[0]} has {row[1]} units left (reorder at {row[2]})",))

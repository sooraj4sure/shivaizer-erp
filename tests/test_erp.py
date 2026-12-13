"""Full ERP tests: CRUD, order lifecycle, inventory, admin, search,
export, chat history, settings — with RBAC + tenant isolation on writes.
"""
import os

os.environ["AI_MODE"] = "offline"
os.environ.pop("ANTHROPIC_API_KEY", None)

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app

PASSWORD = "Demo@123"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    app = create_app(tmp_path_factory.mktemp("erp-full"))
    with TestClient(app) as c:
        yield c


def login(client, email):
    r = client.post("/api/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_seeded_data_volume_and_dashboard_charts(client):
    h = login(client, "admin@acme.example")
    dash = client.get("/api/dashboard", headers=h).json()
    assert dash["sales"][0]["order_count"] == 72
    assert dash["purchases"][0]["order_count"] == 60
    assert len(dash["charts"]["sales_by_month"]) >= 5
    assert dash["charts"]["sales_by_category"]
    assert dash["alerts"]
    assert client.get("/api/customers", headers=h).json()["total"] == 24
    assert client.get("/api/products", headers=h).json()["total"] == 32


def test_customer_crud_and_role_write_limits(client):
    sales = login(client, "sales@acme.example")
    purchase = login(client, "purchase@acme.example")
    viewer = login(client, "viewer@acme.example")
    r = client.post("/api/customers", headers=sales, json={
        "name": "Acme Customer NewCo", "city": "Pune",
        "email": "newco@acme.example", "phone": "+91 9000000000"})
    assert r.status_code == 200, r.text
    cid = r.json()["record"]["id"]
    # Purchase and Viewer cannot create or even list customers.
    assert client.post("/api/customers", headers=purchase,
                       json={"name": "Nope"}).status_code == 403
    assert client.get("/api/customers", headers=purchase).status_code == 403
    assert client.get("/api/customers", headers=viewer).status_code == 403
    # Update + soft delete by sales.
    r = client.put(f"/api/customers/{cid}", headers=sales,
                   json={"city": "Mumbai"})
    assert r.json()["record"]["city"] == "Mumbai"
    assert client.delete(f"/api/customers/{cid}",
                         headers=sales).status_code == 200
    listing = client.get("/api/customers?q=NewCo", headers=sales).json()
    assert listing["total"] == 0


def test_cross_tenant_crud_isolation(client):
    acme = login(client, "admin@acme.example")
    nova = login(client, "admin@nova.example")
    # Nova customer/product/order IDs do not exist in Acme's DB.
    assert client.get("/api/customers/2001", headers=acme).status_code == 404
    assert client.put("/api/customers/2001", headers=acme,
                      json={"city": "Hacked"}).status_code == 404
    assert client.delete("/api/customers/2001",
                         headers=acme).status_code == 404
    # Nova data untouched.
    record = client.get("/api/customers/2001", headers=nova).json()["record"]
    assert record["city"] != "Hacked"
    # Search never crosses tenants.
    results = client.get("/api/search?q=Nova", headers=acme).json()["results"]
    assert all("Nova" not in r["title"] for r in results)


def test_sales_order_lifecycle_deducts_stock(client):
    sales = login(client, "sales@acme.example")
    product = client.get("/api/products/1201", headers=sales).json()["record"]
    before = product["quantity"]
    assert "cost_price" not in product  # sales never sees cost
    r = client.post("/api/sales-orders", headers=sales, json={
        "customer_id": 1001, "order_date": "2026-12-12",
        "amount_paid": 0,
        "items": [{"product_id": 1201, "quantity": 2}]})
    assert r.status_code == 200, r.text
    record, items = r.json()["record"], r.json()["items"]
    assert record["total"] == 2 * product["selling_price"]
    assert record["payment_status"] == "unpaid"
    assert record["invoice_no"].startswith("INV-")
    assert "cost_total" not in record
    assert len(items) == 1
    after = client.get("/api/products/1201", headers=sales).json()["record"]
    assert after["quantity"] == before - 2
    # Record full payment.
    r = client.put(f"/api/sales-orders/{record['id']}/payment",
                   headers=sales, json={"amount_paid": record["total"]})
    assert r.json()["record"]["payment_status"] == "paid"
    assert r.json()["record"]["balance"] == 0
    # Overselling is blocked; purchase role cannot create sales orders.
    r = client.post("/api/sales-orders", headers=sales, json={
        "customer_id": 1001, "order_date": "2026-12-12",
        "items": [{"product_id": 1201, "quantity": 99999}]})
    assert r.status_code == 400
    purchase = login(client, "purchase@acme.example")
    r = client.post("/api/sales-orders", headers=purchase, json={
        "customer_id": 1001, "order_date": "2026-12-12",
        "items": [{"product_id": 1201, "quantity": 1}]})
    assert r.status_code == 403
    # Cross-tenant customer/product IDs are rejected.
    r = client.post("/api/sales-orders", headers=sales, json={
        "customer_id": 2001, "order_date": "2026-12-12",
        "items": [{"product_id": 1201, "quantity": 1}]})
    assert r.status_code == 404


def test_purchase_order_restocks_and_stock_adjust(client):
    purchase = login(client, "purchase@acme.example")
    sales = login(client, "sales@acme.example")
    before = client.get("/api/products/1202",
                        headers=purchase).json()["record"]["quantity"]
    r = client.post("/api/purchase-orders", headers=purchase, json={
        "vendor_id": 1101, "order_date": "2026-12-12",
        "items": [{"product_id": 1202, "quantity": 10, "unit_cost": 400}]})
    assert r.status_code == 200, r.text
    assert r.json()["record"]["total"] == 4000
    after = client.get("/api/products/1202",
                       headers=purchase).json()["record"]["quantity"]
    assert after == before + 10
    # Stock adjustment: purchase yes, sales no, never below zero.
    assert client.post("/api/inventory/adjust", headers=purchase, json={
        "product_id": 1202, "change_qty": -3,
        "reason": "Damaged"}).status_code == 200
    assert client.post("/api/inventory/adjust", headers=sales, json={
        "product_id": 1202, "change_qty": 5}).status_code == 403
    assert client.post("/api/inventory/adjust", headers=purchase, json={
        "product_id": 1202, "change_qty": -99999}).status_code == 400
    movements = client.get("/api/stock-movements",
                           headers=purchase).json()["rows"]
    assert any(m["reason"] == "Damaged" for m in movements)
    assert client.get("/api/stock-movements",
                      headers=sales).status_code == 403


def test_admin_user_management_and_deactivation(client):
    admin = login(client, "admin@acme.example")
    sales = login(client, "sales@acme.example")
    assert client.get("/api/users", headers=sales).status_code == 403
    r = client.post("/api/users", headers=admin, json={
        "email": "newhire@acme.example", "display_name": "New Hire",
        "role": "sales", "password": "Welcome@123"})
    assert r.status_code == 200, r.text
    uid = r.json()["record"]["id"]
    # New user can login, belongs to Acme only.
    r = client.post("/api/login", json={
        "email": "newhire@acme.example", "password": "Welcome@123"})
    assert r.status_code == 200
    assert r.json()["user"]["tenant_id"] == "acme"
    # Duplicate email rejected; cross-tenant admin cannot touch this user.
    assert client.post("/api/users", headers=admin, json={
        "email": "newhire@acme.example", "display_name": "Dup",
        "role": "viewer", "password": "Welcome@123"}).status_code == 409
    nova_admin = login(client, "admin@nova.example")
    assert client.put(f"/api/users/{uid}", headers=nova_admin,
                      json={"role": "admin"}).status_code == 404
    # Deactivate -> login blocked.
    client.put(f"/api/users/{uid}", headers=admin, json={"is_active": 0})
    assert client.post("/api/login", json={
        "email": "newhire@acme.example",
        "password": "Welcome@123"}).status_code == 401


def test_settings_search_export_and_notifications(client):
    admin = login(client, "admin@acme.example")
    sales = login(client, "sales@acme.example")
    assert client.get("/api/settings", headers=sales).status_code == 200
    assert client.put("/api/settings", headers=sales, json={
        "settings": {"currency": "USD"}}).status_code == 403
    r = client.put("/api/settings", headers=admin, json={
        "settings": {"company_name": "Acme Traders Pvt Ltd"}})
    assert r.json()["settings"]["company_name"] == "Acme Traders Pvt Ltd"
    # Search is role-filtered: sales finds customers, not vendors.
    results = client.get("/api/search?q=Acme", headers=sales).json()["results"]
    kinds = {r["kind"] for r in results}
    assert "customers" in kinds and "vendors" not in kinds
    # CSV export respects tool permissions.
    r = client.get("/api/reports/top_customers/export", headers=sales)
    assert r.status_code == 200 and "customer_name" in r.text
    assert client.get("/api/reports/vendor_spend/export",
                      headers=sales).status_code == 403
    # Notifications exist for low stock; viewer gets none.
    notes = client.get("/api/notifications", headers=admin).json()
    assert notes["total"] >= 1
    viewer = login(client, "viewer@acme.example")
    assert client.get("/api/notifications",
                      headers=viewer).json()["total"] == 0


def test_ai_new_tools_history_and_suggestions(client):
    admin = login(client, "admin@acme.example")
    sales = login(client, "sales@acme.example")
    for question, tool in [
            ("Sales by month", "sales_by_month"),
            ("Who owes us money?", "outstanding_receivables"),
            ("What should we reorder?", "reorder_suggestions"),
            ("What were total sales in November 2026?", "sales_summary")]:
        r = client.post("/api/ask", headers=admin, json={"question": question})
        assert r.status_code == 200, (question, r.text)
        assert r.json()["tool"] == tool, (question, r.json())
        assert r.json()["rows"]
    # November filter actually restricts the summary.
    r = client.post("/api/ask", headers=admin, json={
        "question": "What were total sales in November 2026?"}).json()
    assert r["rows"][0]["first_order"] >= "2026-11-01"
    assert r["rows"][0]["last_order"] <= "2026-11-30"
    # Sales cannot use reorder suggestions (contains cost prices).
    r = client.post("/api/ask", headers=sales,
                    json={"question": "What should we reorder?"})
    assert r.status_code == 403 and "cost" not in r.text.lower()
    # History is per-user; suggestions are role-specific.
    history = client.get("/api/chat/history", headers=admin).json()["rows"]
    assert any("Sales by month" in h["question"] for h in history)
    suggestions = client.get("/api/copilot/suggestions",
                             headers=sales).json()["suggestions"]
    assert suggestions and all("vendor" not in s.lower() for s in suggestions)


def test_change_password(client):
    h = login(client, "viewer@nova.example")
    assert client.post("/api/change-password", headers=h, json={
        "current_password": "wrong",
        "new_password": "NewPass@123"}).status_code == 401
    assert client.post("/api/change-password", headers=h, json={
        "current_password": PASSWORD,
        "new_password": "NewPass@123"}).status_code == 200
    assert client.post("/api/login", json={
        "email": "viewer@nova.example",
        "password": "NewPass@123"}).status_code == 200
    # Restore for other tests sharing this app instance.
    h2 = login.__wrapped__ if hasattr(login, "__wrapped__") else None
    r = client.post("/api/login", json={
        "email": "viewer@nova.example", "password": "NewPass@123"})
    token = {"Authorization": f"Bearer {r.json()['access_token']}"}
    client.post("/api/change-password", headers=token, json={
        "current_password": "NewPass@123", "new_password": PASSWORD})


def test_third_tenant_and_extra_demo_users(client):
    # Zenith is a fully isolated third tenant.
    zenith = login(client, "admin@zenith.example")
    dash = client.get("/api/dashboard", headers=zenith).json()
    assert dash["tenant_name"] == "Zenith Wholesale"
    assert dash["sales"][0]["order_count"] == 72
    assert client.get("/api/customers/1001", headers=zenith).status_code == 404
    r = client.post("/api/ask", headers=zenith,
                    json={"question": "Show Acme sales"})
    assert r.status_code == 403 and "Acme Customer" not in r.text
    # Extra demo users (24 total) can login with correct tenant/role.
    for email, tenant, role in [
            ("manager@acme.example", "acme", "admin"),
            ("rahul.sales@acme.example", "acme", "sales"),
            ("arun.purchase@nova.example", "nova", "purchase"),
            ("auditor@zenith.example", "zenith", "viewer"),
            ("isha.sales@zenith.example", "zenith", "sales")]:
        me = client.get("/api/me", headers=login(client, email)).json()
        assert me["tenant_id"] == tenant and me["role"] == role
    admin = login(client, "admin@acme.example")
    users = client.get("/api/users", headers=admin).json()
    assert users["total"] >= 8
    assert all(u["email"].endswith("@acme.example") for u in users["rows"])


def test_migration_from_prototype_database(tmp_path):
    """Regression: upgrading an existing prototype-era DB (old schema,
    no is_active/created_at columns) must not crash on startup."""
    import sqlite3
    from backend.database import Database
    from backend.security import hash_password
    identity = sqlite3.connect(tmp_path / "identity.db")
    identity.executescript(
        "CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL);"
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE,"
        " display_name TEXT NOT NULL, password_hash TEXT NOT NULL,"
        " tenant_id TEXT NOT NULL, role TEXT NOT NULL);"
        "CREATE TABLE audit_log (id INTEGER PRIMARY KEY,"
        " ts TEXT NOT NULL DEFAULT (datetime('now')), user_email TEXT,"
        " tenant_id TEXT, role TEXT, action TEXT, detail TEXT,"
        " allowed INTEGER NOT NULL);")
    identity.execute("INSERT INTO tenants VALUES ('acme','Acme Traders')")
    identity.execute(
        "INSERT INTO users (email,display_name,password_hash,tenant_id,role)"
        " VALUES (?,?,?,?,?)",
        ("admin@acme.example", "Asha Admin", hash_password(PASSWORD),
         "acme", "admin"))
    identity.commit(); identity.close()
    for tenant, base in [("acme", 1000), ("nova", 2000)]:
        conn = sqlite3.connect(tmp_path / f"tenant_{tenant}.db")
        conn.executescript(
            "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT,"
            " city TEXT, email TEXT);"
            "CREATE TABLE vendors (id INTEGER PRIMARY KEY, name TEXT,"
            " city TEXT, email TEXT);"
            "CREATE TABLE products (id INTEGER PRIMARY KEY, sku TEXT,"
            " name TEXT, category TEXT, selling_price REAL, cost_price REAL);"
            "CREATE TABLE inventory (product_id INTEGER PRIMARY KEY,"
            " warehouse TEXT, quantity INTEGER, reorder_level INTEGER);"
            "CREATE TABLE sales_orders (id INTEGER PRIMARY KEY,"
            " customer_id INTEGER, order_date TEXT, status TEXT,"
            " total REAL, cost_total REAL);"
            "CREATE TABLE purchase_orders (id INTEGER PRIMARY KEY,"
            " vendor_id INTEGER, order_date TEXT, status TEXT, total REAL);")
        conn.execute("INSERT INTO customers VALUES (?,?,?,?)",
                     (base + 1, f"{tenant} old customer", "Pune", "x@y.example"))
        conn.commit(); conn.close()
    db = Database(tmp_path)  # must migrate + enrich without crashing
    with db.identity() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 24
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        assert {"is_active", "created_at"} <= cols
    with db.tenant("acme") as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM sales_orders").fetchone()[0] >= 36

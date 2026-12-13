"""Full ERP APIs: CRUD, orders, inventory, admin, search, export.

Every route follows the same pattern:
1. Principal comes from the verified JWT (tenant + role).
2. Role is checked against backend/permissions.py before any query.
3. Queries run only against the caller's own tenant database, with
   allowlisted table/column names and bound parameters.
4. Writes are audited; order creation is transactional and updates
   inventory + stock movements atomically.
"""
from __future__ import annotations

import csv
import io
import re
import sqlite3

from fastapi import Body, Depends, FastAPI, HTTPException, Query
from fastapi import Path as FPath
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from .database import TENANTS, Database
from .permissions import can_read_entity, can_write_entity
from .security import KNOWN_ROLES, Principal, hash_password, verify_password
from .tools import Forbidden, run_tool

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

ENTITIES = {
    "customers": {
        "table": "customers",
        "fields": ["name", "city", "email", "phone", "address"],
        "required": ["name"],
        "search": ["name", "city", "email", "phone"],
        "select": "id,name,city,email,phone,address,is_active",
    },
    "vendors": {
        "table": "vendors",
        "fields": ["name", "city", "email", "phone", "address", "payment_terms"],
        "required": ["name"],
        "search": ["name", "city", "email", "phone"],
        "select": "id,name,city,email,phone,address,payment_terms,is_active",
    },
    "products": {
        "table": "products",
        "fields": ["sku", "name", "category", "selling_price", "cost_price",
                   "unit", "tax_rate"],
        "required": ["sku", "name", "selling_price", "cost_price"],
        "search": ["sku", "name", "category"],
        "select": None,  # role-dependent, see _product_select
    },
}


class OrderItem(BaseModel):
    product_id: int
    quantity: int = Field(gt=0, le=100000)
    unit_cost: float | None = Field(default=None, ge=0)


class SalesOrderCreate(BaseModel):
    customer_id: int
    order_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    payment_status: str = "paid"
    amount_paid: float = Field(default=0, ge=0)
    items: list[OrderItem] = Field(min_length=1, max_length=50)


class PurchaseOrderCreate(BaseModel):
    vendor_id: int
    order_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    expected_date: str | None = None
    payment_status: str = "paid"
    amount_paid: float = Field(default=0, ge=0)
    items: list[OrderItem] = Field(min_length=1, max_length=50)


class PaymentUpdate(BaseModel):
    amount_paid: float = Field(ge=0)
    payment_status: str | None = None


class StockAdjust(BaseModel):
    product_id: int
    change_qty: int
    reason: str = Field(default="Manual adjustment", max_length=200)


class UserCreate(BaseModel):
    email: str = Field(max_length=200)
    display_name: str = Field(min_length=1, max_length=200)
    role: str
    password: str = Field(min_length=8, max_length=200)


class PasswordBody(BaseModel):
    current_password: str = ""
    new_password: str = Field(min_length=8, max_length=200)


def _product_select(role: str) -> str:
    # Sales never receives cost_price; Admin/Purchase do.
    cost = ",p.cost_price" if role in {"admin", "purchase"} else ""
    return (f"p.id,p.sku,p.name,p.category,p.selling_price{cost},p.unit,"
            "p.tax_rate,p.is_active,COALESCE(i.quantity,0) AS quantity,"
            "COALESCE(i.reorder_level,0) AS reorder_level")


def register_routes(app: FastAPI, db: Database, current_user) -> None:
    def require_read(user: Principal, entity: str) -> None:
        if not can_read_entity(user.role, entity):
            db.audit(user.email, user.tenant_id, user.role, "read",
                     f"denied entity={entity}", False)
            raise HTTPException(403, "Your role does not have access to this data")

    def require_write(user: Principal, entity: str) -> None:
        if not can_write_entity(user.role, entity):
            db.audit(user.email, user.tenant_id, user.role, "write",
                     f"denied entity={entity}", False)
            raise HTTPException(403, "Your role does not have access to this data")

    def paginate(rows: list[dict], total: int, page: int, page_size: int) -> dict:
        return {"rows": rows, "total": total, "page": page, "page_size": page_size}

    def list_query(conn, base_sql: str, count_sql: str, params: list,
                   page: int, page_size: int) -> dict:
        total = conn.execute(count_sql, params).fetchone()[0]
        rows = [dict(r) for r in conn.execute(
            base_sql + " LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size]).fetchall()]
        return paginate(rows, total, page, page_size)

    # ---------------------------------------------------------- entities
    def list_entity(entity: str = FPath(pattern="^(customers|vendors|products|sales-orders|purchase-orders|inventory|stock-movements|notifications|users)$"), q: str = "", status: str = "",
                    category: str = "", page: int = Query(1, ge=1),
                    page_size: int = Query(20, ge=1, le=100),
                    user: Principal = Depends(current_user)):
        if entity in ENTITIES:
            require_read(user, entity)
            cfg = ENTITIES[entity]
            where, params = ["1=1"], []
            if entity in ("customers", "vendors", "products"):
                where.append("is_active = 1" if entity != "products"
                             else "p.is_active = 1")
            if q:
                prefix = "p." if entity == "products" else ""
                where.append("(" + " OR ".join(
                    f"{prefix}{c} LIKE ?" for c in cfg["search"]) + ")")
                params += [f"%{q}%"] * len(cfg["search"])
            if category and entity == "products":
                where.append("p.category = ?")
                params.append(category)
            clause = " AND ".join(where)
            with db.tenant(user.tenant_id) as conn:
                if entity == "products":
                    base = (f"SELECT {_product_select(user.role)} FROM products p"
                            " LEFT JOIN inventory i ON i.product_id = p.id"
                            f" WHERE {clause} ORDER BY p.name")
                    count = f"SELECT COUNT(*) FROM products p WHERE {clause}"
                else:
                    base = (f"SELECT {cfg['select']} FROM {cfg['table']}"
                            f" WHERE {clause} ORDER BY name")
                    count = f"SELECT COUNT(*) FROM {cfg['table']} WHERE {clause}"
                return list_query(conn, base, count, params, page, page_size)

        if entity in ("sales-orders", "purchase-orders"):
            require_read(user, entity)
            sales = entity == "sales-orders"
            table = "sales_orders" if sales else "purchase_orders"
            join_table = "customers" if sales else "vendors"
            fk = "customer_id" if sales else "vendor_id"
            name_col = "customer_name" if sales else "vendor_name"
            where, params = ["1=1"], []
            if q:
                where.append("(j.name LIKE ? OR CAST(o.id AS TEXT) LIKE ?"
                             + (" OR o.invoice_no LIKE ?" if sales else "") + ")")
                params += [f"%{q}%", f"%{q}%"] + ([f"%{q}%"] if sales else [])
            if status:
                where.append("o.payment_status = ?")
                params.append(status)
            clause = " AND ".join(where)
            extra = ",o.invoice_no,o.due_date" if sales else ",o.expected_date"
            with db.tenant(user.tenant_id) as conn:
                base = (f"SELECT o.id,o.{fk},j.name AS {name_col},o.order_date,"
                        f"o.status,o.total,o.payment_status,o.amount_paid,"
                        f"ROUND(o.total-o.amount_paid,2) AS balance{extra}"
                        f" FROM {table} o JOIN {join_table} j ON j.id=o.{fk}"
                        f" WHERE {clause} ORDER BY o.order_date DESC,o.id DESC")
                count = (f"SELECT COUNT(*) FROM {table} o"
                         f" JOIN {join_table} j ON j.id=o.{fk} WHERE {clause}")
                return list_query(conn, base, count, params, page, page_size)

        if entity == "inventory":
            require_read(user, entity)
            where, params = ["p.is_active = 1"], []
            if q:
                where.append("(p.name LIKE ? OR p.sku LIKE ? OR p.category LIKE ?)")
                params += [f"%{q}%"] * 3
            if status == "low":
                where.append("i.quantity <= i.reorder_level")
            clause = " AND ".join(where)
            with db.tenant(user.tenant_id) as conn:
                base = ("SELECT i.product_id,p.sku,p.name AS product_name,"
                        "p.category,i.warehouse,i.quantity,i.reorder_level,"
                        "p.selling_price FROM inventory i"
                        " JOIN products p ON p.id=i.product_id"
                        f" WHERE {clause} ORDER BY i.quantity ASC")
                count = ("SELECT COUNT(*) FROM inventory i"
                         " JOIN products p ON p.id=i.product_id"
                         f" WHERE {clause}")
                return list_query(conn, base, count, params, page, page_size)

        if entity == "stock-movements":
            require_read(user, entity)
            with db.tenant(user.tenant_id) as conn:
                base = ("SELECT m.id,m.product_id,p.name AS product_name,"
                        "m.change_qty,m.reason,m.reference,m.created_at"
                        " FROM stock_movements m"
                        " JOIN products p ON p.id=m.product_id"
                        " ORDER BY m.id DESC")
                return list_query(conn, base,
                                  "SELECT COUNT(*) FROM stock_movements",
                                  [], page, page_size)

        if entity == "notifications":
            if user.role == "viewer":  # aggregate-only role: no row alerts
                return paginate([], 0, page, page_size)
            with db.tenant(user.tenant_id) as conn:
                base = ("SELECT id,title,detail,severity,is_read,created_at"
                        " FROM notifications ORDER BY id DESC")
                return list_query(conn, base,
                                  "SELECT COUNT(*) FROM notifications",
                                  [], page, page_size)

        if entity == "users":
            require_read(user, entity)
            with db.identity() as conn:
                rows = [dict(r) for r in conn.execute(
                    "SELECT id,email,display_name,role,is_active,created_at"
                    " FROM users WHERE tenant_id=? ORDER BY email",
                    (user.tenant_id,)).fetchall()]
            return paginate(rows, len(rows), 1, len(rows) or 1)

        raise HTTPException(404, "Not found")

    def get_entity(entity: str = FPath(pattern="^(customers|vendors|products|sales-orders|purchase-orders|inventory|stock-movements|notifications|users)$"), record_id: int = FPath(),
                   user: Principal = Depends(current_user)):
        if entity in ENTITIES:
            require_read(user, entity)
            with db.tenant(user.tenant_id) as conn:
                if entity == "products":
                    row = conn.execute(
                        f"SELECT {_product_select(user.role)} FROM products p"
                        " LEFT JOIN inventory i ON i.product_id=p.id"
                        " WHERE p.id=?", (record_id,)).fetchone()
                else:
                    cfg = ENTITIES[entity]
                    row = conn.execute(
                        f"SELECT {cfg['select']} FROM {cfg['table']} WHERE id=?",
                        (record_id,)).fetchone()
            if row is None:
                raise HTTPException(404, "Record not found")
            return {"record": dict(row)}

        if entity in ("sales-orders", "purchase-orders"):
            require_read(user, entity)
            sales = entity == "sales-orders"
            table = "sales_orders" if sales else "purchase_orders"
            join_table = "customers" if sales else "vendors"
            fk = "customer_id" if sales else "vendor_id"
            name_col = "customer_name" if sales else "vendor_name"
            with db.tenant(user.tenant_id) as conn:
                row = conn.execute(
                    f"SELECT o.*,j.name AS {name_col},"
                    f"ROUND(o.total-o.amount_paid,2) AS balance"
                    f" FROM {table} o JOIN {join_table} j ON j.id=o.{fk}"
                    " WHERE o.id=?", (record_id,)).fetchone()
                if row is None:
                    raise HTTPException(404, "Record not found")
                record = dict(row)
                if user.role == "sales":
                    record.pop("cost_total", None)
                items = [dict(r) for r in conn.execute(
                    "SELECT i.*,p.name AS product_name,p.sku"
                    f" FROM {'sales' if sales else 'purchase'}_order_items i"
                    " JOIN products p ON p.id=i.product_id"
                    " WHERE i.order_id=?", (record_id,)).fetchall()]
            return {"record": record, "items": items}

        if entity == "users":
            require_read(user, entity)
            with db.identity() as conn:
                row = conn.execute(
                    "SELECT id,email,display_name,role,is_active,created_at"
                    " FROM users WHERE id=? AND tenant_id=?",
                    (record_id, user.tenant_id)).fetchone()
            if row is None:
                raise HTTPException(404, "Record not found")
            return {"record": dict(row)}

        raise HTTPException(404, "Not found")

    def _clean_fields(entity: str, body: dict, creating: bool) -> dict:
        cfg = ENTITIES[entity]
        data = {k: body[k] for k in cfg["fields"] if k in body}
        if creating:
            for field in cfg["required"]:
                if data.get(field) in (None, ""):
                    raise HTTPException(422, f"{field} is required")
        if "email" in data and data["email"] and not EMAIL_RE.match(str(data["email"])):
            raise HTTPException(422, "Invalid email")
        for field in ("selling_price", "cost_price", "tax_rate"):
            if field in data:
                try:
                    data[field] = float(data[field])
                except (TypeError, ValueError):
                    raise HTTPException(422, f"{field} must be a number") from None
                if data[field] < 0:
                    raise HTTPException(422, f"{field} cannot be negative")
        return data

    def create_entity(entity: str = FPath(pattern="^(customers|vendors|products)$"), body: dict = Body(...),
                      user: Principal = Depends(current_user)):
        if entity not in ENTITIES:
            raise HTTPException(404, "Not found")
        require_write(user, entity)
        data = _clean_fields(entity, body, creating=True)
        cfg = ENTITIES[entity]
        cols = ",".join(data)
        marks = ",".join("?" * len(data))
        with db.tenant(user.tenant_id) as conn:
            try:
                cur = conn.execute(
                    f"INSERT INTO {cfg['table']} ({cols}) VALUES ({marks})",
                    list(data.values()))
            except sqlite3.IntegrityError as exc:
                raise HTTPException(409, f"Duplicate or invalid value: {exc}") from None
            new_id = cur.lastrowid
            if entity == "products":
                conn.execute(
                    "INSERT OR IGNORE INTO inventory VALUES (?, 'Main Warehouse', ?, ?)",
                    (new_id, int(body.get("quantity", 0) or 0),
                     int(body.get("reorder_level", 10) or 10)))
        db.audit(user.email, user.tenant_id, user.role, "create",
                 f"entity={entity} id={new_id}", True)
        return get_entity(entity, new_id, user)

    def update_entity(entity: str = FPath(pattern="^(customers|vendors|products|sales-orders|purchase-orders|inventory|stock-movements|notifications|users)$"), record_id: int = FPath(), body: dict = Body(...),
                      user: Principal = Depends(current_user)):
        if entity == "users":
            require_write(user, entity)
            updates = {k: body[k] for k in ("display_name", "role", "is_active")
                       if k in body}
            if "role" in updates and updates["role"] not in KNOWN_ROLES:
                raise HTTPException(422, "Unknown role")
            if not updates:
                raise HTTPException(422, "Nothing to update")
            with db.identity() as conn:
                cur = conn.execute(
                    "UPDATE users SET " + ",".join(f"{k}=?" for k in updates)
                    + " WHERE id=? AND tenant_id=?",
                    [*updates.values(), record_id, user.tenant_id])
                if cur.rowcount == 0:
                    raise HTTPException(404, "Record not found")
            db.audit(user.email, user.tenant_id, user.role, "update",
                     f"entity=users id={record_id}", True)
            return get_entity("users", record_id, user)
        if entity not in ENTITIES:
            raise HTTPException(404, "Not found")
        require_write(user, entity)
        data = _clean_fields(entity, body, creating=False)
        if entity == "products" and user.role == "sales":
            data.pop("cost_price", None)
        if not data:
            raise HTTPException(422, "Nothing to update")
        cfg = ENTITIES[entity]
        with db.tenant(user.tenant_id) as conn:
            try:
                cur = conn.execute(
                    f"UPDATE {cfg['table']} SET "
                    + ",".join(f"{k}=?" for k in data) + " WHERE id=?",
                    [*data.values(), record_id])
            except sqlite3.IntegrityError as exc:
                raise HTTPException(409, f"Duplicate or invalid value: {exc}") from None
            if cur.rowcount == 0:
                raise HTTPException(404, "Record not found")
            if entity == "products" and "reorder_level" in body:
                conn.execute(
                    "UPDATE inventory SET reorder_level=? WHERE product_id=?",
                    (int(body["reorder_level"]), record_id))
        db.audit(user.email, user.tenant_id, user.role, "update",
                 f"entity={entity} id={record_id}", True)
        return get_entity(entity, record_id, user)

    def delete_entity(entity: str = FPath(pattern="^(customers|vendors|products)$"), record_id: int = FPath(),
                      user: Principal = Depends(current_user)):
        if entity not in ENTITIES:
            raise HTTPException(404, "Not found")
        require_write(user, entity)
        cfg = ENTITIES[entity]
        with db.tenant(user.tenant_id) as conn:
            cur = conn.execute(
                f"UPDATE {cfg['table']} SET is_active=0 WHERE id=?",
                (record_id,))
            if cur.rowcount == 0:
                raise HTTPException(404, "Record not found")
        db.audit(user.email, user.tenant_id, user.role, "delete",
                 f"entity={entity} id={record_id}", True)
        return {"deleted": True, "id": record_id}

    # ------------------------------------------------------------- orders
    @app.post("/api/sales-orders")
    def create_sales_order(body: SalesOrderCreate,
                           user: Principal = Depends(current_user)):
        require_write(user, "sales-orders")
        with db.tenant(user.tenant_id) as conn:
            customer = conn.execute(
                "SELECT id FROM customers WHERE id=? AND is_active=1",
                (body.customer_id,)).fetchone()
            if customer is None:
                raise HTTPException(404, "Customer not found")
            lines, total, cost_total = [], 0.0, 0.0
            for item in body.items:
                product = conn.execute(
                    "SELECT p.*,COALESCE(i.quantity,0) AS stock FROM products p"
                    " LEFT JOIN inventory i ON i.product_id=p.id"
                    " WHERE p.id=? AND p.is_active=1",
                    (item.product_id,)).fetchone()
                if product is None:
                    raise HTTPException(404, f"Product {item.product_id} not found")
                if product["stock"] < item.quantity:
                    raise HTTPException(
                        400, f"Insufficient stock for {product['name']}: "
                             f"{product['stock']} available")
                line_total = round(item.quantity * product["selling_price"], 2)
                total += line_total
                cost_total += item.quantity * product["cost_price"]
                lines.append((item, product, line_total))
            amount_paid = min(body.amount_paid, total)
            status = ("paid" if amount_paid >= total
                      else "partial" if amount_paid > 0 else "unpaid")
            cur = conn.execute(
                "INSERT INTO sales_orders (customer_id,order_date,status,total,"
                "cost_total,payment_status,amount_paid) VALUES (?,?, 'completed',?,?,?,?)",
                (body.customer_id, body.order_date, round(total, 2),
                 round(cost_total, 2), status, amount_paid))
            order_id = cur.lastrowid
            conn.execute("UPDATE sales_orders SET invoice_no=? WHERE id=?",
                         (f"INV-{order_id}", order_id))
            for item, product, line_total in lines:
                conn.execute(
                    "INSERT INTO sales_order_items"
                    " (order_id,product_id,quantity,unit_price,line_total)"
                    " VALUES (?,?,?,?,?)",
                    (order_id, item.product_id, item.quantity,
                     product["selling_price"], line_total))
                conn.execute(
                    "UPDATE inventory SET quantity=quantity-? WHERE product_id=?",
                    (item.quantity, item.product_id))
                conn.execute(
                    "INSERT INTO stock_movements"
                    " (product_id,change_qty,reason,reference) VALUES (?,?,?,?)",
                    (item.product_id, -item.quantity, "Sales order",
                     f"INV-{order_id}"))
                remaining = conn.execute(
                    "SELECT quantity,reorder_level FROM inventory"
                    " WHERE product_id=?", (item.product_id,)).fetchone()
                if remaining and remaining[0] <= remaining[1]:
                    conn.execute(
                        "INSERT INTO notifications (title,detail,severity)"
                        " VALUES ('Low stock alert',?,'warning')",
                        (f"{product['name']} has {remaining[0]} units left",))
        db.audit(user.email, user.tenant_id, user.role, "create",
                 f"sales order id={order_id} total={round(total,2)}", True)
        return get_entity("sales-orders", order_id, user)

    @app.post("/api/purchase-orders")
    def create_purchase_order(body: PurchaseOrderCreate,
                              user: Principal = Depends(current_user)):
        require_write(user, "purchase-orders")
        with db.tenant(user.tenant_id) as conn:
            vendor = conn.execute(
                "SELECT id FROM vendors WHERE id=? AND is_active=1",
                (body.vendor_id,)).fetchone()
            if vendor is None:
                raise HTTPException(404, "Vendor not found")
            lines, total = [], 0.0
            for item in body.items:
                product = conn.execute(
                    "SELECT * FROM products WHERE id=? AND is_active=1",
                    (item.product_id,)).fetchone()
                if product is None:
                    raise HTTPException(404, f"Product {item.product_id} not found")
                unit_cost = item.unit_cost if item.unit_cost is not None \
                    else product["cost_price"]
                line_total = round(item.quantity * unit_cost, 2)
                total += line_total
                lines.append((item, product, unit_cost, line_total))
            amount_paid = min(body.amount_paid, total)
            status = ("paid" if amount_paid >= total
                      else "partial" if amount_paid > 0 else "unpaid")
            cur = conn.execute(
                "INSERT INTO purchase_orders (vendor_id,order_date,status,total,"
                "expected_date,payment_status,amount_paid)"
                " VALUES (?,?, 'received',?,?,?,?)",
                (body.vendor_id, body.order_date, round(total, 2),
                 body.expected_date, status, amount_paid))
            order_id = cur.lastrowid
            for item, product, unit_cost, line_total in lines:
                conn.execute(
                    "INSERT INTO purchase_order_items"
                    " (order_id,product_id,quantity,unit_cost,line_total)"
                    " VALUES (?,?,?,?,?)",
                    (order_id, item.product_id, item.quantity, unit_cost,
                     line_total))
                conn.execute(
                    "INSERT INTO inventory (product_id,warehouse,quantity,"
                    "reorder_level) VALUES (?, 'Main Warehouse', ?, 10)"
                    " ON CONFLICT(product_id) DO UPDATE"
                    " SET quantity=quantity+excluded.quantity",
                    (item.product_id, item.quantity))
                conn.execute(
                    "INSERT INTO stock_movements"
                    " (product_id,change_qty,reason,reference) VALUES (?,?,?,?)",
                    (item.product_id, item.quantity, "Purchase order",
                     f"PO-{order_id}"))
        db.audit(user.email, user.tenant_id, user.role, "create",
                 f"purchase order id={order_id} total={round(total,2)}", True)
        return get_entity("purchase-orders", order_id, user)

    def update_payment(entity: str = FPath(pattern="^(sales-orders|purchase-orders)$"), record_id: int = FPath(), body: PaymentUpdate = Body(...),
                       user: Principal = Depends(current_user)):
        if entity not in ("sales-orders", "purchase-orders"):
            raise HTTPException(404, "Not found")
        require_write(user, entity)
        table = "sales_orders" if entity == "sales-orders" else "purchase_orders"
        with db.tenant(user.tenant_id) as conn:
            row = conn.execute(f"SELECT total FROM {table} WHERE id=?",
                               (record_id,)).fetchone()
            if row is None:
                raise HTTPException(404, "Record not found")
            amount_paid = min(body.amount_paid, row[0])
            status = ("paid" if amount_paid >= row[0]
                      else "partial" if amount_paid > 0 else "unpaid")
            conn.execute(
                f"UPDATE {table} SET amount_paid=?,payment_status=? WHERE id=?",
                (amount_paid, status, record_id))
        db.audit(user.email, user.tenant_id, user.role, "payment",
                 f"entity={entity} id={record_id} paid={amount_paid}", True)
        return get_entity(entity, record_id, user)

    @app.post("/api/inventory/adjust")
    def adjust_stock(body: StockAdjust,
                     user: Principal = Depends(current_user)):
        require_write(user, "inventory")
        if body.change_qty == 0:
            raise HTTPException(422, "change_qty cannot be zero")
        with db.tenant(user.tenant_id) as conn:
            row = conn.execute(
                "SELECT quantity FROM inventory WHERE product_id=?",
                (body.product_id,)).fetchone()
            if row is None:
                raise HTTPException(404, "Product not found in inventory")
            if row[0] + body.change_qty < 0:
                raise HTTPException(400, "Stock cannot go below zero")
            conn.execute(
                "UPDATE inventory SET quantity=quantity+? WHERE product_id=?",
                (body.change_qty, body.product_id))
            conn.execute(
                "INSERT INTO stock_movements"
                " (product_id,change_qty,reason,reference) VALUES (?,?,?,?)",
                (body.product_id, body.change_qty, body.reason, "ADJUST"))
        db.audit(user.email, user.tenant_id, user.role, "stock-adjust",
                 f"product={body.product_id} change={body.change_qty}", True)
        return {"adjusted": True, "product_id": body.product_id}

    # ------------------------------------------------------ admin / users
    @app.post("/api/users")
    def create_user(body: UserCreate, user: Principal = Depends(current_user)):
        require_write(user, "users")
        if body.role not in KNOWN_ROLES:
            raise HTTPException(422, "Unknown role")
        if not EMAIL_RE.match(body.email):
            raise HTTPException(422, "Invalid email")
        with db.identity() as conn:
            try:
                cur = conn.execute(
                    "INSERT INTO users (email,display_name,password_hash,"
                    "tenant_id,role) VALUES (?,?,?,?,?)",
                    (body.email.strip().lower(), body.display_name,
                     hash_password(body.password), user.tenant_id, body.role))
            except sqlite3.IntegrityError:
                raise HTTPException(409, "Email already exists") from None
            new_id = cur.lastrowid
        db.audit(user.email, user.tenant_id, user.role, "create",
                 f"user id={new_id} role={body.role}", True)
        return get_entity("users", new_id, user)

    @app.post("/api/users/{record_id}/reset-password")
    def reset_password(record_id: int, body: PasswordBody,
                       user: Principal = Depends(current_user)):
        require_write(user, "users")
        with db.identity() as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash=? WHERE id=? AND tenant_id=?",
                (hash_password(body.new_password), record_id, user.tenant_id))
            if cur.rowcount == 0:
                raise HTTPException(404, "Record not found")
        db.audit(user.email, user.tenant_id, user.role, "reset-password",
                 f"user id={record_id}", True)
        return {"reset": True}

    @app.post("/api/change-password")
    def change_password(body: PasswordBody,
                        user: Principal = Depends(current_user)):
        with db.identity() as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE id=?",
                (user.user_id,)).fetchone()
            if row is None or not verify_password(body.current_password, row[0]):
                raise HTTPException(401, "Current password is incorrect")
            conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                         (hash_password(body.new_password), user.user_id))
        db.audit(user.email, user.tenant_id, user.role, "change-password",
                 "password changed", True)
        return {"changed": True}

    # ------------------------------------------------- settings / misc
    @app.get("/api/settings")
    def get_settings(user: Principal = Depends(current_user)):
        with db.tenant(user.tenant_id) as conn:
            rows = conn.execute("SELECT key,value FROM tenant_settings").fetchall()
        return {"settings": {r[0]: r[1] for r in rows}}

    @app.put("/api/settings")
    def put_settings(body: dict, user: Principal = Depends(current_user)):
        require_write(user, "settings")
        settings = body.get("settings", body)
        allowed = {"company_name", "currency", "low_stock_alerts", "ai_enabled"}
        updates = {k: str(v) for k, v in settings.items() if k in allowed}
        with db.tenant(user.tenant_id) as conn:
            for key, value in updates.items():
                conn.execute(
                    "INSERT INTO tenant_settings VALUES (?,?)"
                    " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, value))
        db.audit(user.email, user.tenant_id, user.role, "settings",
                 f"updated {sorted(updates)}", True)
        return get_settings(user)

    @app.post("/api/notifications/{record_id}/read")
    def read_notification(record_id: int,
                          user: Principal = Depends(current_user)):
        with db.tenant(user.tenant_id) as conn:
            conn.execute("UPDATE notifications SET is_read=1 WHERE id=?",
                         (record_id,))
        return {"read": True}

    @app.post("/api/notifications/read-all")
    def read_all_notifications(user: Principal = Depends(current_user)):
        with db.tenant(user.tenant_id) as conn:
            conn.execute("UPDATE notifications SET is_read=1")
        return {"read": True}

    @app.get("/api/search")
    def search(q: str = "", user: Principal = Depends(current_user)):
        """Global search, role-filtered: entities the role cannot read
        contribute no results, so search cannot leak across roles."""
        if len(q.strip()) < 2:
            return {"results": []}
        like = f"%{q.strip()}%"
        results = []
        checks = [
            ("customers", "SELECT id,name,city FROM customers"
             " WHERE is_active=1 AND (name LIKE ? OR city LIKE ?) LIMIT 5"),
            ("vendors", "SELECT id,name,city FROM vendors"
             " WHERE is_active=1 AND (name LIKE ? OR city LIKE ?) LIMIT 5"),
            ("products", "SELECT id,name,sku FROM products"
             " WHERE is_active=1 AND (name LIKE ? OR sku LIKE ?) LIMIT 5"),
            ("sales-orders", "SELECT o.id,c.name,o.invoice_no FROM sales_orders o"
             " JOIN customers c ON c.id=o.customer_id"
             " WHERE c.name LIKE ? OR o.invoice_no LIKE ? LIMIT 5"),
            ("purchase-orders", "SELECT p.id,v.name,CAST(p.id AS TEXT)"
             " FROM purchase_orders p JOIN vendors v ON v.id=p.vendor_id"
             " WHERE v.name LIKE ? OR CAST(p.id AS TEXT) LIKE ? LIMIT 5"),
        ]
        with db.tenant(user.tenant_id) as conn:
            for entity, sql in checks:
                if not can_read_entity(user.role, entity):
                    continue
                for row in conn.execute(sql, (like, like)).fetchall():
                    results.append({"kind": entity, "id": row[0],
                                    "title": row[1], "subtitle": row[2] or ""})
        return {"results": results}

    @app.get("/api/reports/{tool}/export")
    def export_report(tool: str, limit: int = 25,
                      user: Principal = Depends(current_user)):
        with db.tenant(user.tenant_id) as conn:
            try:
                rows = run_tool(conn, user, tool, {"limit": limit})
            except Forbidden as exc:
                raise HTTPException(403, str(exc)) from None
        output = io.StringIO()
        if rows:
            writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        db.audit(user.email, user.tenant_id, user.role, "export",
                 f"tool={tool} rows={len(rows)}", True)
        return PlainTextResponse(
            output.getvalue(), media_type="text/csv",
            headers={"Content-Disposition":
                     f'attachment; filename="{tool}.csv"'})

    @app.get("/api/copilot/suggestions")
    def suggestions(user: Principal = Depends(current_user)):
        by_role = {
            "admin": ["What are total sales?", "Sales by month",
                      "Show product margins", "Who owes us money?",
                      "What should we reorder?", "Top 5 customers"],
            "sales": ["What are total sales?", "Top 5 customers",
                      "Which items are low in stock?",
                      "Who owes us money?", "Sales by category"],
            "purchase": ["What is total purchases?",
                         "Which vendor did we spend the most with?",
                         "What should we reorder?", "Who do we owe?",
                         "Inventory by category"],
            "viewer": ["What are total sales?", "Sales by month",
                       "Show inventory summary", "What is total purchases?"],
        }
        return {"suggestions": by_role.get(user.role, [])}

    @app.get("/api/chat/history")
    def chat_history(user: Principal = Depends(current_user)):
        with db.identity() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT question,answer,tool,ts AS created_at FROM chat_messages"
                " WHERE user_email=? AND tenant_id=? ORDER BY id DESC LIMIT 30",
                (user.email, user.tenant_id)).fetchall()]
        return {"rows": rows}

    # Generic entity routes registered LAST so specific routes above
    # (/api/settings, /api/search, /api/sales-orders, ...) match first.
    app.get("/api/{entity}")(list_entity)
    app.get("/api/{entity}/{record_id}")(get_entity)
    app.post("/api/{entity}")(create_entity)
    app.put("/api/{entity}/{record_id}")(update_entity)
    app.delete("/api/{entity}/{record_id}")(delete_entity)
    app.put("/api/{entity}/{record_id}/payment")(update_payment)

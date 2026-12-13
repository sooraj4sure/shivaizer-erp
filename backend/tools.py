"""Allowlisted report tools — the only queries the AI can ever run.

Query-generation safety model:
- The LLM (or offline parser) selects a tool NAME from this fixed list
  and supplies typed arguments. It never produces SQL text.
- Each tool is a hand-written, parameterized query. User/LLM values are
  bound as parameters, never interpolated into SQL strings.
- LIMIT is clamped server-side; there is no argument that can name a
  table, column, tenant, or database.
- Role permission is re-checked here (not only in the HTTP layer), so
  the AI path and the REST path share exactly one enforcement point.
- Result columns are allowlisted per tool and then passed through
  permissions.strip_sensitive() as defence in depth.
"""
from __future__ import annotations

import sqlite3

from .permissions import can_run_tool, strip_sensitive
from .security import Principal

MAX_LIMIT = 25


class Forbidden(Exception):
    """Role may not run this tool. Message contains no data."""


def _date_filter(args: dict, column: str) -> tuple[str, tuple]:
    """Validated optional start/end date filter. Values are bound as
    parameters; malformed dates are ignored rather than interpolated."""
    import re
    clauses, params = [], []
    for key, op in (("start_date", ">="), ("end_date", "<=")):
        value = str(args.get(key, ""))
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            clauses.append(f"{column} {op} ?")
            params.append(value)
    return (" AND " + " AND ".join(clauses) if clauses else ""), tuple(params)


def _clamp_limit(value: object, default: int = 5) -> int:
    try:
        return max(1, min(int(value), MAX_LIMIT))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[dict]:
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


# Each implementation receives ONLY a connection to the caller's own
# tenant database (opened by the caller from the verified JWT claim).
def _sales_summary(conn, principal, args):
    clause, params = _date_filter(args, "order_date")
    return _rows(conn, f"""
        SELECT COUNT(*) AS order_count, COALESCE(SUM(total),0) AS sales_total,
               COALESCE(ROUND(AVG(total),2),0) AS average_order_value,
               MIN(order_date) AS first_order, MAX(order_date) AS last_order
        FROM sales_orders WHERE status = 'completed'{clause}""", params)


def _top_customers(conn, principal, args):
    return _rows(conn, """
        SELECT c.name AS customer_name, c.city, COUNT(*) AS order_count,
               SUM(s.total) AS revenue
        FROM sales_orders s JOIN customers c ON c.id = s.customer_id
        WHERE s.status = 'completed'
        GROUP BY c.id ORDER BY revenue DESC LIMIT ?""",
        (_clamp_limit(args.get("limit")),))


def _recent_sales(conn, principal, args):
    return _rows(conn, """
        SELECT s.id AS order_id, s.order_date, c.name AS customer_name,
               s.status, s.total AS revenue
        FROM sales_orders s JOIN customers c ON c.id = s.customer_id
        ORDER BY s.order_date DESC, s.id DESC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _purchase_summary(conn, principal, args):
    clause, params = _date_filter(args, "order_date")
    return _rows(conn, f"""
        SELECT COUNT(*) AS order_count, COALESCE(SUM(total),0) AS purchase_total,
               COALESCE(ROUND(AVG(total),2),0) AS average_order_value,
               MIN(order_date) AS first_order, MAX(order_date) AS last_order
        FROM purchase_orders WHERE status = 'received'{clause}""", params)


def _vendor_spend(conn, principal, args):
    return _rows(conn, """
        SELECT v.name AS vendor_name, v.city, COUNT(*) AS order_count,
               SUM(p.total) AS purchase_total
        FROM purchase_orders p JOIN vendors v ON v.id = p.vendor_id
        WHERE p.status = 'received'
        GROUP BY v.id ORDER BY purchase_total DESC LIMIT ?""",
        (_clamp_limit(args.get("limit")),))


def _recent_purchases(conn, principal, args):
    return _rows(conn, """
        SELECT p.id AS order_id, p.order_date, v.name AS vendor_name,
               p.status, p.total AS purchase_total
        FROM purchase_orders p JOIN vendors v ON v.id = p.vendor_id
        ORDER BY p.order_date DESC, p.id DESC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _low_stock_items(conn, principal, args):
    # Quantity/availability only — no cost or selling price columns, so
    # this is safe for both Sales and Purchase roles.
    return _rows(conn, """
        SELECT p.sku, p.name AS product_name, p.category,
               i.quantity, i.reorder_level, i.warehouse
        FROM inventory i JOIN products p ON p.id = i.product_id
        WHERE i.quantity <= i.reorder_level
        ORDER BY i.quantity ASC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _inventory_summary(conn, principal, args):
    # Cost value is included only for roles allowed to see costs; the
    # column is not even selected for Sales/Viewer.
    if principal.role in {"admin", "purchase"}:
        return _rows(conn, """
            SELECT COUNT(*) AS product_count, SUM(i.quantity) AS total_units,
                   SUM(CASE WHEN i.quantity <= i.reorder_level THEN 1 ELSE 0 END)
                       AS low_stock_count,
                   ROUND(SUM(i.quantity * p.cost_price), 2) AS inventory_cost_value
            FROM inventory i JOIN products p ON p.id = i.product_id""")
    return _rows(conn, """
        SELECT COUNT(*) AS product_count, SUM(quantity) AS total_units,
               SUM(CASE WHEN quantity <= reorder_level THEN 1 ELSE 0 END)
                   AS low_stock_count
        FROM inventory""")


def _product_margins(conn, principal, args):
    return _rows(conn, """
        SELECT sku, name AS product_name, selling_price, cost_price,
               ROUND(selling_price - cost_price, 2) AS margin,
               ROUND(100.0 * (selling_price - cost_price) / selling_price, 1)
                   AS margin_pct
        FROM products ORDER BY margin_pct DESC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _sales_by_month(conn, principal, args):
    clause, params = _date_filter(args, "order_date")
    return _rows(conn, f"""
        SELECT substr(order_date,1,7) AS month, COUNT(*) AS order_count,
               SUM(total) AS sales_total
        FROM sales_orders WHERE status='completed'{clause}
        GROUP BY month ORDER BY month LIMIT ?""",
        params + (_clamp_limit(args.get("limit"), 12),))


def _purchase_by_month(conn, principal, args):
    clause, params = _date_filter(args, "order_date")
    return _rows(conn, f"""
        SELECT substr(order_date,1,7) AS month, COUNT(*) AS order_count,
               SUM(total) AS purchase_total
        FROM purchase_orders WHERE status='received'{clause}
        GROUP BY month ORDER BY month LIMIT ?""",
        params + (_clamp_limit(args.get("limit"), 12),))


def _sales_by_category(conn, principal, args):
    clause, params = _date_filter(args, "s.order_date")
    return _rows(conn, f"""
        SELECT p.category, SUM(i.quantity) AS units_sold,
               ROUND(SUM(i.line_total),2) AS revenue
        FROM sales_order_items i
        JOIN sales_orders s ON s.id = i.order_id
        JOIN products p ON p.id = i.product_id
        WHERE s.status='completed'{clause}
        GROUP BY p.category ORDER BY revenue DESC LIMIT ?""",
        params + (_clamp_limit(args.get("limit"), 10),))


def _outstanding_receivables(conn, principal, args):
    return _rows(conn, """
        SELECT c.name AS customer_name, COUNT(*) AS unpaid_orders,
               ROUND(SUM(s.total - s.amount_paid),2) AS outstanding
        FROM sales_orders s JOIN customers c ON c.id = s.customer_id
        WHERE s.amount_paid < s.total
        GROUP BY c.id ORDER BY outstanding DESC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _outstanding_payables(conn, principal, args):
    return _rows(conn, """
        SELECT v.name AS vendor_name, COUNT(*) AS unpaid_orders,
               ROUND(SUM(p.total - p.amount_paid),2) AS outstanding
        FROM purchase_orders p JOIN vendors v ON v.id = p.vendor_id
        WHERE p.amount_paid < p.total
        GROUP BY v.id ORDER BY outstanding DESC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _inventory_by_category(conn, principal, args):
    if principal.role in {"admin", "purchase"}:
        return _rows(conn, """
            SELECT p.category, COUNT(*) AS product_count,
                   SUM(i.quantity) AS total_units,
                   ROUND(SUM(i.quantity * p.cost_price),2) AS inventory_cost_value
            FROM inventory i JOIN products p ON p.id = i.product_id
            GROUP BY p.category ORDER BY total_units DESC LIMIT ?""",
            (_clamp_limit(args.get("limit"), 10),))
    return _rows(conn, """
        SELECT p.category, COUNT(*) AS product_count,
               SUM(i.quantity) AS total_units
        FROM inventory i JOIN products p ON p.id = i.product_id
        GROUP BY p.category ORDER BY total_units DESC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


def _reorder_suggestions(conn, principal, args):
    return _rows(conn, """
        SELECT p.sku, p.name AS product_name, i.quantity, i.reorder_level,
               MAX(i.reorder_level * 2 - i.quantity, 0) AS suggested_order_qty,
               p.cost_price,
               ROUND(MAX(i.reorder_level * 2 - i.quantity, 0) * p.cost_price, 2)
                   AS estimated_cost
        FROM inventory i JOIN products p ON p.id = i.product_id
        WHERE i.quantity <= i.reorder_level
        ORDER BY i.quantity ASC LIMIT ?""",
        (_clamp_limit(args.get("limit"), 10),))


TOOLS = {
    "sales_summary": _sales_summary,
    "top_customers": _top_customers,
    "recent_sales": _recent_sales,
    "purchase_summary": _purchase_summary,
    "vendor_spend": _vendor_spend,
    "recent_purchases": _recent_purchases,
    "low_stock_items": _low_stock_items,
    "inventory_summary": _inventory_summary,
    "product_margins": _product_margins,
    "sales_by_month": _sales_by_month,
    "purchase_by_month": _purchase_by_month,
    "sales_by_category": _sales_by_category,
    "outstanding_receivables": _outstanding_receivables,
    "outstanding_payables": _outstanding_payables,
    "inventory_by_category": _inventory_by_category,
    "reorder_suggestions": _reorder_suggestions,
}

TOOL_DESCRIPTIONS = {
    "sales_summary": "Total sales, order count and average order value",
    "top_customers": "Customers ranked by revenue",
    "recent_sales": "Most recent sales orders",
    "purchase_summary": "Total purchases, order count and average order value",
    "vendor_spend": "Vendors ranked by purchase spend",
    "recent_purchases": "Most recent purchase orders",
    "low_stock_items": "Products at or below reorder level",
    "inventory_summary": "Product count, total units and low-stock count",
    "product_margins": "Product selling price, cost price and margin (admin only)",
    "sales_by_month": "Sales total grouped by month",
    "purchase_by_month": "Purchase total grouped by month",
    "sales_by_category": "Revenue and units sold grouped by product category",
    "outstanding_receivables": "Customers with unpaid/partially paid sales balances",
    "outstanding_payables": "Vendors with unpaid/partially paid purchase balances",
    "inventory_by_category": "Stock units grouped by product category",
    "reorder_suggestions": "Low-stock products with suggested reorder quantity and cost",
}


def run_tool(conn: sqlite3.Connection, principal: Principal,
             tool: str, args: dict | None = None) -> list[dict]:
    """Single enforcement point for REST reports and AI tool calls."""
    if tool not in TOOLS:
        raise Forbidden("Unknown report")
    if not can_run_tool(principal.role, tool):
        raise Forbidden("Your role does not have access to this data")
    rows = TOOLS[tool](conn, principal, args or {})
    return strip_sensitive(principal.role, rows)

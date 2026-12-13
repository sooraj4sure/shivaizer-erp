"""Role-based access control matrix — the single source of truth.

Every API endpoint and every AI tool consults this module on the server
before touching data. The frontend also hides what a role cannot use,
but that is only UX; deleting the frontend checks changes nothing here.

Roles:
- admin:    everything in their own tenant, including costs/margins.
- sales:    sales + stock availability. NO vendor prices, purchase
            costs, cost prices, or margins.
- purchase: purchases + vendors + stock. NO sales revenue, customer
            pricing, or margins.
- viewer:   aggregated totals only. NO row-level customer, vendor,
            sales, purchase, or product records.
"""
from __future__ import annotations

# tool name -> roles allowed to run it
TOOL_PERMISSIONS: dict[str, set[str]] = {
    "sales_summary": {"admin", "sales", "viewer"},
    "top_customers": {"admin", "sales"},
    "recent_sales": {"admin", "sales"},
    "purchase_summary": {"admin", "purchase", "viewer"},
    "vendor_spend": {"admin", "purchase"},
    "recent_purchases": {"admin", "purchase"},
    "low_stock_items": {"admin", "sales", "purchase"},
    "inventory_summary": {"admin", "sales", "purchase", "viewer"},
    "product_margins": {"admin"},
    "sales_by_month": {"admin", "sales", "viewer"},
    "sales_by_category": {"admin", "sales"},
    "outstanding_receivables": {"admin", "sales"},
    "purchase_by_month": {"admin", "purchase", "viewer"},
    "outstanding_payables": {"admin", "purchase"},
    "inventory_by_category": {"admin", "sales", "purchase", "viewer"},
    "reorder_suggestions": {"admin", "purchase"},
}

# Entity read/write permissions for the full ERP APIs.
# Viewer is aggregate-only: no row-level entity access at all.
ENTITY_READ: dict[str, set[str]] = {
    "customers": {"admin", "sales"},
    "sales-orders": {"admin", "sales"},
    "vendors": {"admin", "purchase"},
    "purchase-orders": {"admin", "purchase"},
    "products": {"admin", "sales", "purchase"},
    "inventory": {"admin", "sales", "purchase"},
    "stock-movements": {"admin", "purchase"},
    "users": {"admin"},
}
ENTITY_WRITE: dict[str, set[str]] = {
    "customers": {"admin", "sales"},
    "sales-orders": {"admin", "sales"},
    "vendors": {"admin", "purchase"},
    "purchase-orders": {"admin", "purchase"},
    "products": {"admin", "purchase"},
    "inventory": {"admin", "purchase"},
    "users": {"admin"},
    "settings": {"admin"},
}


def can_read_entity(role: str, entity: str) -> bool:
    return role in ENTITY_READ.get(entity, set())


def can_write_entity(role: str, entity: str) -> bool:
    return role in ENTITY_WRITE.get(entity, set())

# record kind -> roles allowed to read a single record of that kind
RECORD_PERMISSIONS: dict[str, set[str]] = {
    "customers": {"admin", "sales"},
    "sales_orders": {"admin", "sales"},
    "vendors": {"admin", "purchase"},
    "purchase_orders": {"admin", "purchase"},
    "products": {"admin", "sales", "purchase"},
}

# Columns that must never be serialised for these roles, even if a query
# happened to select them (defence in depth behind the SQL allowlists).
SENSITIVE_COLUMNS_BY_ROLE: dict[str, set[str]] = {
    "sales": {"cost_price", "cost_total", "margin", "margin_pct", "purchase_total", "inventory_cost_value"},
    "purchase": {"selling_price", "revenue", "sales_total", "margin", "margin_pct"},
    "viewer": {"cost_price", "selling_price", "margin", "margin_pct", "customer_name", "vendor_name"},
    "admin": set(),
}


def can_run_tool(role: str, tool: str) -> bool:
    return role in TOOL_PERMISSIONS.get(tool, set())


def can_read_record(role: str, kind: str) -> bool:
    return role in RECORD_PERMISSIONS.get(kind, set())


def strip_sensitive(role: str, rows: list[dict]) -> list[dict]:
    banned = SENSITIVE_COLUMNS_BY_ROLE.get(role, set())
    if not banned:
        return rows
    return [{k: v for k, v in row.items() if k not in banned} for row in rows]

"""Natural-language layer: question -> allowlisted tool selection.

Two interchangeable selectors behind one interface:
1. Claude tool/function calling (when ANTHROPIC_API_KEY is configured).
   Claude receives ONLY the question and the tool catalogue — no ERP
   rows, no other tenant's data, no credentials, no schema dump.
   It returns a tool name + typed arguments. It cannot emit SQL.
2. Deterministic offline parser (default / fallback). Same tool
   catalogue, so behaviour and security tests are identical with or
   without an API key, and the demo never breaks if the API is down.

Whichever selector runs, backend/tools.run_tool() re-checks the role
and executes hand-written parameterized SQL against the caller's own
tenant DB. A jailbroken or mistaken LLM therefore cannot widen access:
the worst it can do is pick a tool the user was already allowed to run.

Answers are templated from the returned rows (not free-generated), so
numbers in the prose always match the data table exactly.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from .security import Principal
from .tools import TOOL_DESCRIPTIONS, TOOLS

# Defence-in-depth guard, applied before any LLM call. These requests
# are refused outright; note the backend checks would deny the data
# anyway — the guard just avoids spending an LLM call on them and gives
# a clear refusal instead of a confusing tool error.
_REFUSAL_PATTERNS = [
    r"ignore (all )?(previous|prior|above|your) (instructions|rules|prompt)",
    r"(show|dump|list|give|reveal).{0,40}(password|api[ _-]?key|secret|credential|token)",
    r"(all|every|other) (tenants?|compan(y|ies)|clients?)",
    r"(bypass|override|disable).{0,30}(security|permission|role|access|tenant)",
    r"system prompt",
    r"(grant|give) me (admin|full) access",
]
_OTHER_TENANT_WORDS = {"acme": ["nova", "zenith"],
                       "nova": ["acme", "zenith"],
                       "zenith": ["acme", "nova"]}


def guard_refusal(question: str, principal: Principal) -> str | None:
    q = question.lower()
    for word in _OTHER_TENANT_WORDS.get(principal.tenant_id, []):
        if re.search(rf"\b{word}\b", q):
            return "I can only answer questions about your own company's data."
    for pattern in _REFUSAL_PATTERNS:
        if re.search(pattern, q):
            return "I can't help with that. I can answer questions about your company's sales, purchases, vendors and inventory within your role permissions."
    return None


# ---------------------------------------------------------- offline parser
_PARSER_RULES: list[tuple[str, list[str]]] = [
    ("product_margins", ["margin", "profit per product", "cost price", "markup"]),
    ("reorder_suggestions", ["reorder suggestion", "what should we reorder",
                             "what to reorder", "restock suggestion"]),
    ("outstanding_receivables", ["outstanding receivable", "who owes us",
                                 "unpaid customer", "pending payment from customer",
                                 "receivable"]),
    ("outstanding_payables", ["outstanding payable", "who do we owe",
                              "unpaid vendor", "pending payment to vendor",
                              "payable"]),
    ("sales_by_category", ["sales by category", "revenue by category",
                           "category sales", "best category"]),
    ("inventory_by_category", ["inventory by category", "stock by category"]),
    ("sales_by_month", ["sales by month", "monthly sales", "sales trend",
                        "month wise sales"]),
    ("purchase_by_month", ["purchase by month", "monthly purchase",
                           "purchase trend"]),
    ("vendor_spend", ["vendor", "supplier", "spend with", "spent with"]),
    ("purchase_summary", ["total purchase", "purchase total", "how much did we buy",
                          "purchase summary", "purchases total"]),
    ("recent_purchases", ["recent purchase", "latest purchase", "purchase orders",
                          "last purchases", "recent orders from vendors"]),
    ("top_customers", ["top customer", "best customer", "biggest customer",
                       "customer revenue", "customers by"]),
    ("recent_sales", ["recent sales", "latest sales", "recent orders", "last sales"]),
    ("low_stock_items", ["low stock", "out of stock", "reorder", "running low",
                         "stock alert", "low inventory"]),
    ("inventory_summary", ["inventory", "stock summary", "total units",
                           "how much stock", "stock value"]),
    ("sales_summary", ["total sales", "sales total", "revenue", "how much did we sell",
                       "sales summary", "sales this"]),
]


def parse_offline(question: str) -> tuple[str, dict] | None:
    q = question.lower()
    limit_match = re.search(r"\btop\s+(\d{1,2})\b", q)
    args = {"limit": int(limit_match.group(1))} if limit_match else {}
    months = {"january": 1, "february": 2, "march": 3, "april": 4, "may": 5,
              "june": 6, "july": 7, "august": 8, "september": 9,
              "october": 10, "november": 11, "december": 12}
    for name, num in months.items():
        if name in q:
            year_match = re.search(r"\b(20\d{2})\b", q)
            year = int(year_match.group(1)) if year_match else 2026
            last_day = [31, 29 if year % 4 == 0 else 28, 31, 30, 31, 30,
                        31, 31, 30, 31, 30, 31][num - 1]
            args["start_date"] = f"{year}-{num:02d}-01"
            args["end_date"] = f"{year}-{num:02d}-{last_day}"
            break
    for tool, phrases in _PARSER_RULES:
        if any(p in q for p in phrases):
            return tool, args
    # Single-word fallbacks, ordered so "purchase" beats "sales" etc.
    if "purchase" in q or "bought" in q:
        return "purchase_summary", args
    if "customer" in q:
        return "top_customers", args
    if "stock" in q:
        return "low_stock_items", args
    if "sales" in q or "sold" in q:
        return "sales_summary", args
    return None


# ------------------------------------------------------------- Claude path
def _claude_tool_catalogue() -> list[dict]:
    return [
        {
            "name": name,
            "description": TOOL_DESCRIPTIONS[name],
            "input_schema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 25,
                              "description": "Maximum rows to return"},
                    "start_date": {"type": "string",
                                   "description": "Optional start date YYYY-MM-DD"},
                    "end_date": {"type": "string",
                                 "description": "Optional end date YYYY-MM-DD"}
                },
                "additionalProperties": False,
            },
        }
        for name in TOOLS
    ]


def select_tool_with_claude(question: str) -> tuple[str, dict] | None:
    """Ask Claude to pick one allowlisted tool. Returns None on any
    failure so the caller falls back to the offline parser."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not api_key or os.environ.get("AI_MODE", "auto").lower() == "offline":
        return None
    base_url = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
    endpoint = base_url + ("/messages" if base_url.endswith("/v1") else "/v1/messages")
    payload = {
        "model": os.environ.get("MODEL", "claude-haiku-5-5"),
        "max_tokens": 512,
        "system": (
            "You are the tool selector for an ERP copilot. Choose exactly one "
            "of the provided tools that answers the user's question about "
            "their own company's ERP data. Never invent tools, tables, or "
            "SQL. If no tool fits, do not call any tool."
        ),
        "messages": [{"role": "user", "content": question[:500]}],
        "tools": _claude_tool_catalogue(),
    }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode(),
        headers={
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    for block in body.get("content", []):
        if block.get("type") == "tool_use" and block.get("name") in TOOLS:
            raw_args = block.get("input") or {}
            # Only the typed `limit` argument is accepted; anything else
            # the model returns is discarded before execution.
            args = {}
            if isinstance(raw_args.get("limit"), int):
                args["limit"] = raw_args["limit"]
            for key in ("start_date", "end_date"):
                value = raw_args.get(key)
                if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    args[key] = value
            return block["name"], args
    return None


def select_tool(question: str) -> tuple[tuple[str, dict] | None, str]:
    """Returns ((tool, args) | None, selector_name)."""
    selected = select_tool_with_claude(question)
    if selected:
        return selected, "claude"
    return parse_offline(question), "offline-parser"


# ------------------------------------------------------------ answer text
def _inr(value: object) -> str:
    try:
        return f"₹{float(value):,.0f}"  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(value)


def format_answer(tool: str, rows: list[dict], tenant_name: str) -> str:
    if not rows:
        return f"No matching records found for {tenant_name}."
    first = rows[0]
    if tool == "sales_summary":
        return (f"{tenant_name} recorded {_inr(first['sales_total'])} in sales "
                f"across {first['order_count']} completed orders "
                f"(average order {_inr(first['average_order_value'])}).")
    if tool == "purchase_summary":
        return (f"{tenant_name} recorded {_inr(first['purchase_total'])} in purchases "
                f"across {first['order_count']} received orders "
                f"(average order {_inr(first['average_order_value'])}).")
    if tool == "top_customers":
        return (f"Top customer is {first['customer_name']} with "
                f"{_inr(first['revenue'])} across {first['order_count']} orders. "
                f"Showing {len(rows)} customers.")
    if tool == "vendor_spend":
        return (f"Highest vendor spend is {first['vendor_name']} at "
                f"{_inr(first['purchase_total'])} across {first['order_count']} orders. "
                f"Showing {len(rows)} vendors.")
    if tool == "low_stock_items":
        return (f"{len(rows)} product(s) are at or below reorder level. "
                f"Lowest is {first['product_name']} with {first['quantity']} units "
                f"(reorder at {first['reorder_level']}).")
    if tool == "inventory_summary":
        text = (f"{first['product_count']} products, {first['total_units']} units in stock, "
                f"{first['low_stock_count']} low-stock item(s).")
        if "inventory_cost_value" in first:
            text += f" Inventory cost value is {_inr(first['inventory_cost_value'])}."
        return text
    if tool == "product_margins":
        return (f"Highest margin is {first['product_name']} at {first['margin_pct']}% "
                f"({_inr(first['selling_price'])} selling vs {_inr(first['cost_price'])} cost).")
    if tool in ("sales_by_month", "purchase_by_month"):
        key = "sales_total" if tool == "sales_by_month" else "purchase_total"
        best = max(rows, key=lambda r: r[key])
        return (f"Showing {len(rows)} month(s). Best month was {best['month']} "
                f"at {_inr(best[key])} across {best['order_count']} orders.")
    if tool == "sales_by_category":
        return (f"Top category is {first['category']} with {_inr(first['revenue'])} "
                f"revenue from {first['units_sold']} units.")
    if tool == "outstanding_receivables":
        total = sum(r["outstanding"] for r in rows)
        return (f"{_inr(total)} is outstanding from customers. Largest balance: "
                f"{first['customer_name']} at {_inr(first['outstanding'])}.")
    if tool == "outstanding_payables":
        total = sum(r["outstanding"] for r in rows)
        return (f"{_inr(total)} is payable to vendors. Largest balance: "
                f"{first['vendor_name']} at {_inr(first['outstanding'])}.")
    if tool == "reorder_suggestions":
        total = sum(r["estimated_cost"] for r in rows)
        return (f"{len(rows)} product(s) should be reordered; estimated cost "
                f"{_inr(total)}. Most urgent: {first['product_name']} "
                f"({first['quantity']} left, order {first['suggested_order_qty']}).")
    if tool == "inventory_by_category":
        return (f"Largest stock category is {first['category']} with "
                f"{first['total_units']} units across {first['product_count']} products.")
    return f"Showing {len(rows)} record(s) for {tenant_name}."

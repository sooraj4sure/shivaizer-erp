# Shivaizer ERP AI Copilot — Full Multi-Tenant ERP

Complete end-to-end ERP built on the Shivaizer AI Copilot design:
**three tenants** (Acme Traders, Nova Retail, Zenith Wholesale),
**24 demo users** across **four roles** (Admin / Sales / Purchase /
Viewer), full CRUD, sales & purchase order lifecycles with line items,
payments and inventory movements, reports with CSV export, global
search, notifications, admin user management, settings, audit log, and
a natural-language AI Copilot over sales, purchases, vendors and
inventory — all with **backend-enforced tenant isolation + RBAC** and
safe tool/function-calling (the LLM never writes SQL).

Per tenant seed data: 24 customers, 23 vendors, 32 products,
72 sales orders, 60 purchase orders (Jun–Dec 2026) with line items,
partial payments, stock movements and low-stock notifications.

Design target: Angular frontend + Java Spring Boot backend + separate
MySQL database per client. This prototype implements the same contracts
and security model with Python/FastAPI (explicitly allowed for the AI
service) so it runs anywhere in about a minute. See
[docs/architecture-security.md](docs/architecture-security.md) for the
production mapping.

Interactive UI: animated gradient dashboard hero, count-up KPI cards with sparklines and 3D tilt, switchable sales/purchases trend + bar charts with hover values, category donut, skeleton loading, typing indicator in Copilot, ripple buttons, animated tables/modals/toasts and login — all vanilla CSS/JS, no CDN, respects `prefers-reduced-motion`.

## Quick start (no API key needed)

```bash
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn backend.app:app --port 8000
```

Open <http://localhost:8000> — databases are created and seeded
automatically on first run (one DB file per tenant under `data/`).

## Demo users (password `Demo@123` for all)

| Tenant | Admin | Sales | Purchase | Viewer |
|---|---|---|---|---|
| Acme Traders | admin@acme.example | sales@acme.example | purchase@acme.example | viewer@acme.example |
| Nova Retail | admin@nova.example | sales@nova.example | purchase@nova.example | viewer@nova.example |
| Zenith Wholesale | admin@zenith.example | sales@zenith.example | purchase@zenith.example | viewer@zenith.example |

Plus 12 more users (manager/rahul.sales/sneha.purchase/auditor @acme,
manager/divya.sales/arun.purchase/auditor @nova,
manager/isha.sales/tara.purchase/auditor @zenith) — 24 total, all
`Demo@123`. Login page has one-click demo buttons for the 12 main users.

Try: login as `sales@acme.example`, ask *"Which vendor did we spend the
most with?"* → refused by the backend. Login as `purchase@acme.example`,
ask the same → answered. Ask any Acme user about "Nova" → refused.

## Enable real Claude tool-calling (optional)

```bash
cp .env.example .env   # then fill in your key; never commit .env
uvicorn backend.app:app --port 8000   # .env is loaded automatically
```

`ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL` (e.g. a gateway URL),
`MODEL` (default `claude-haiku-5-5`). Claude only *selects* an
allowlisted tool; authorization and SQL execution stay in the backend.
Without a key (or if the API is unreachable) a deterministic offline
parser selects the same tools, so the demo and tests always work.
`AI_MODE=offline` forces the parser. `GET /health` shows the active mode.

## Run the security tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

32 tests, mostly negative: cross-tenant record access, client-supplied
`tenant_id` injection, role violations via REST **and** via AI
questions, viewer aggregate-only limits, sensitive-column absence,
tampered JWTs, prompt injection, SQL injection, unauthenticated access.
Each asserts the denial *and* that no forbidden data appears in the
response body. See [test_scenarios.md](test_scenarios.md).

## API

| Endpoint | Description |
|---|---|
| `POST /api/login` | Email/password → JWT with `tenant_id` + `role` claims |
| `GET /api/me` | Current identity from verified JWT |
| `GET /api/dashboard` | Role-filtered KPI cards (forbidden cards absent) |
| `GET /api/reports/{tool}?limit=5` | Allowlisted report tools (see below) |
| `GET /api/records/{kind}/{id}` | Single record; cross-tenant ID → 404 |
| `POST /api/ask` | `{"question": "..."}` → answer + data rows |
| `GET /api/audit` | Admin-only, own-tenant audit trail |

Tools: `sales_summary`, `top_customers`, `recent_sales`,
`sales_by_month`, `sales_by_category`, `outstanding_receivables`,
`purchase_summary`, `vendor_spend`, `recent_purchases`,
`purchase_by_month`, `outstanding_payables`, `low_stock_items`,
`inventory_summary`, `inventory_by_category`, `reorder_suggestions`,
`product_margins` (admin only). Date filters supported
(e.g. “total sales in November 2026”).

Full ERP APIs: CRUD for customers/vendors/products, sales & purchase
order creation (transactional, stock updates, line items, payments),
stock adjustment + movements, notifications, global search, CSV
export, admin user management, tenant settings, chat history,
change password. Pages: Dashboard (charts/alerts), AI Copilot,
Sales Orders, Customers, Purchase Orders, Vendors, Products,
Inventory, Reports, Users, Audit Log, Settings, Profile, Help.

## Permission matrix (enforced server-side, `backend/permissions.py`)

| Capability | Admin | Sales | Purchase | Viewer |
|---|:---:|:---:|:---:|:---:|
| Sales totals | ✅ | ✅ | ❌ | ✅ aggregate |
| Top customers / recent sales | ✅ | ✅ | ❌ | ❌ |
| Purchase totals | ✅ | ❌ | ✅ | ✅ aggregate |
| Vendor spend / recent purchases | ✅ | ❌ | ✅ | ❌ |
| Low-stock items | ✅ | ✅ | ✅ | ❌ |
| Inventory summary | ✅ +cost value | ✅ qty only | ✅ +cost value | ✅ qty only |
| Product margins / cost price | ✅ | ❌ | ❌ | ❌ |
| Audit log | ✅ own tenant | ❌ | ❌ | ❌ |

## MySQL mode

`schema.sql` + `seed_data.sql` create `shivaizer_identity`,
`shivaizer_acme`, `shivaizer_nova`, `shivaizer_zenith` with identical tables/seed as the
prototype. With Docker:

```bash
docker compose up -d mysql   # MySQL 8 on localhost:3306, auto-initialised
```

## Project structure

```
backend/
  app.py          FastAPI routes (Spring Boot controller equivalent)
  security.py     PBKDF2 passwords, HS256 JWT, Principal from claims
  permissions.py  RBAC matrix — single source of truth
  database.py     Per-tenant DB routing (allowlist) + synthetic seed
  tools.py        Allowlisted parameterized report queries
  ai.py           Claude tool-calling + offline parser + injection guard
  routes.py       Full ERP APIs: CRUD, orders, inventory, admin, search, export
frontend/index.html   Dashboard + copilot UI (Angular API contract)
tests/test_security.py  Negative security test suite
schema.sql / seed_data.sql   MySQL 8 DDL + seed
docs/architecture-security.md
candidate_instructions.md / test_scenarios.md
```

## Security highlights

- Tenant identity comes **only** from the verified JWT; request
  body/query/prompt tenant values are ignored (tested).
- Separate database per tenant; the connection is chosen from a
  server-side allowlist — a request can only open its own tenant's DB.
- LLM selects an allowlisted tool name + typed `limit`; it never emits
  SQL, never sees ERP rows or other tenants' data.
- All SQL is hand-written and parameterized; LIMIT is clamped;
  sensitive columns are not selected for roles that may not see them.
- Prompt-injection guard + backend re-authorization on every tool call;
  answers are templated from returned rows so prose matches data.
- Audit log for logins, reports, questions, denials (admin, own tenant).
- No secrets in the repo: `.env.example` only; `.env` is gitignored.

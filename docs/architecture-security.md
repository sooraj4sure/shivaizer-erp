# Architecture & Security Notes

## 1. System shape

```
Angular (prod) / dashboard (prototype)
        │  HTTPS + Bearer JWT
        ▼
Spring Boot (prod) / FastAPI (prototype)  ── authentication, RBAC,
        │                                    tenant routing, audit
        ├──► AI service (Python/FastAPI): question → tool selection
        │         │  Claude tool-calling OR offline parser
        │         ▼  tool name + typed args ONLY (never SQL)
        └──► Report tools: hand-written parameterized SQL
                  │
        ┌─────────┴──────────┐
        ▼                    ▼
 MySQL: shivaizer_acme   MySQL: shivaizer_nova     (+ identity DB)
```

The AI service holds **no database credentials**. It proposes a tool;
the backend authorizes and executes it. Compromising the prompt or the
model output therefore cannot widen data access.

## 2. Identity & tenant propagation

1. `POST /api/login` verifies the password hash (PBKDF2-HMAC-SHA256,
   per-user salt; BCrypt/Argon2 in Spring Security) against the central
   identity DB. Unknown email and wrong password return the identical
   401 (no user enumeration).
2. The server issues a signed JWT: `sub, email, tenant_id, tenant_name,
   role, iat, exp` (1-hour expiry; algorithm pinned to HS256 in the
   prototype, RS256/OIDC in production).
3. Every request rebuilds the `Principal` **only** from verified claims
   (`backend/security.py: verify_token`). Signature, expiry, tenant
   allowlist, and role allowlist are all checked before any data access.
   Editing `tenant_id` or `role` in the payload breaks the signature.
4. Tenant DB selection uses a server-side registry
   (`tenant_id → database`) keyed by the JWT claim. No request field,
   header, URL segment, or prompt text can influence it — the `/api/ask`
   request model does not even define tenant/role fields, and a test
   proves client-supplied values are ignored.

## 3. Backend authorization (RBAC)

`backend/permissions.py` is the single source of truth, consulted by
REST endpoints, record reads, the dashboard, **and** AI tool execution
(`backend/tools.py: run_tool`). Frontend hiding is UX only.

- **Admin** — all tools in own tenant, incl. margins/cost, audit log.
- **Sales** — sales + stock availability; no vendor/purchase/cost/margin.
- **Purchase** — purchases/vendors/stock; no revenue/customer/margin.
- **Viewer** — aggregate totals only; no row-level records.

Column-level control is layered: queries select only allowlisted
columns for the role (e.g. `inventory_cost_value` is not selected for
Sales/Viewer; `cost_price` is admin-only), then
`strip_sensitive()` removes banned columns again as defence in depth.
Dashboard cards a role cannot access are **absent from the JSON**.

Cross-tenant record IDs return 404, not 403: the row does not exist in
the caller's tenant database, and the response reveals nothing about
whether it exists elsewhere.

## 4. Query generation & validation

The LLM never generates SQL. It performs tool/function calling over a
fixed catalogue (`sales_summary`, `top_customers`, `vendor_spend`,
`low_stock_items`, …) with a single typed argument, `limit`
(integer, clamped to 1–25 server-side). Unknown tool names and
unexpected arguments are discarded. Each tool is a hand-written,
parameterized query (`backend/tools.py`); values are bound, never
interpolated. There is no argument that can name a table, column,
tenant, or database, and no write tool exists — the copilot is
read-only by construction. In production the reporting DB user is
additionally `SELECT`-only per tenant database (see `schema.sql`).

## 5. Prompt-injection & data-leakage safeguards

- **Data minimisation to the LLM:** Claude receives the question and
  the tool catalogue only — no ERP rows, no schema dump, no other
  tenant's data, no credentials. (Production note: confirm the LLM
  vendor DPA / data-residency, or self-host; the tool boundary makes
  this a configuration choice, not a redesign.)
- **Guard before the LLM:** requests naming another tenant, asking for
  credentials/secrets, or attempting instruction override are refused
  before any model call (`backend/ai.py: guard_refusal`).
- **Re-authorization after the LLM:** even a jailbroken model can only
  name a tool; `run_tool` re-checks the caller's role. Worst case is a
  tool the user was already allowed to run.
- **Grounded answers:** prose is templated from the returned rows, so
  numbers cannot be hallucinated and row data is never paraphrased
  into leaking extra fields.
- **Indirect injection:** DB content (e.g. a vendor name containing
  instructions) is only ever returned as data in a table; it is never
  fed back into a prompt in this design.
- **Audit:** logins, reports, questions, and denials are logged with
  user/tenant/role/tool; admins can read only their own tenant's log.

## 6. SQL safety

Parameterized queries everywhere; table/column names come from
server-side allowlists (`RECORD_TABLES`, tool functions), never from
input. Record IDs are typed integers in routing. `LIMIT` is clamped.
Security headers (`nosniff`, `DENY` framing, `no-store`) are set on
every response. Secrets come from environment variables; the repo
contains only `.env.example`.

## 7. Deployment assumptions & production mapping

| Concern | Prototype | Production (Shivaizer stack) |
|---|---|---|
| Frontend | Vanilla JS dashboard | Angular, same REST contract |
| Backend | FastAPI | Spring Boot + Spring Security |
| AI service | Python module, Claude/offline | Python/FastAPI service, vendor of choice |
| Tenant DB | SQLite file per tenant | MySQL 8 DB per client, per-tenant DB users |
| Identity | Identity DB + HS256 JWT | Identity DB/IdP + RS256/OIDC, refresh rotation |
| Passwords | PBKDF2-HMAC-SHA256 | BCrypt/Argon2 |
| Secrets | `.env` | Secrets manager, per-tenant DB credentials |
| Transport | Local HTTP | HTTPS everywhere, HSTS, CORS allowlist |

Assumptions: tenant provisioning (creating the client DB, DB users,
admin user, registry entry) is an operator/admin flow, not self-serve;
roles are per-user within one tenant (a user belongs to exactly one
tenant — multi-tenant membership would need a membership table and a
tenant-switch re-issue of the JWT); reporting is read-only; rate
limiting, WAF, backups/PITR per tenant DB, and audit-log retention are
platform concerns to add at deployment. Known prototype limits: no
refresh tokens, no password reset/MFA, in-memory assumptions none
(state is in DBs), question understanding limited to the tool
catalogue (by design — new question types = new reviewed tools).

## 8. Full ERP scope (beyond the prototype)

Pages: Dashboard (KPI cards, monthly/category charts, alerts, recent
activity), AI Copilot (chat, history, suggestions), Sales Orders,
Customers, Purchase Orders, Vendors, Products, Inventory (adjustments
+ movements), Reports (16 tools + CSV export), Users (admin), Audit
Log (admin), Settings, Profile, Help. Global search and notifications
in the topbar, both role-filtered server-side.

Write permissions mirror read permissions: Sales creates customers and
sales orders; Purchase creates vendors, purchase orders, products and
stock adjustments; Admin everything; Viewer nothing (aggregate-only).
Order creation is transactional: totals are computed server-side from
product prices (client-supplied totals are never trusted), stock is
checked and deducted/restocked, line items and stock movements are
written atomically, and low-stock notifications are raised. Payments
track amount_paid/payment_status with outstanding receivables/payables
reports. Soft deletes (is_active) preserve order history. Admin user
management is tenant-scoped; deactivated users cannot log in.

Demo dataset: 3 tenants × (24 customers, 23 vendors, 32 products,
72 sales orders, 60 purchase orders, Jun–Dec 2026, line items, partial
payments, stock movements, notifications) and 24 demo users
(8 per tenant). Existing prototype databases auto-migrate and enrich
on startup; no manual reset needed.

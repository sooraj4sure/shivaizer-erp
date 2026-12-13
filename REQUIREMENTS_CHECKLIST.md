# Requirements Checklist — Shivaizer ERP AI Copilot

Mapping of every brief requirement to where it is implemented and how
to verify it. All items are present in this submission.

| # | Requirement | Status | Evidence / where to verify |
|---|---|---|---|
| 1 | Login/authentication, at least two tenants | ✅ Exceeded | 3 tenants (Acme Traders, Nova Retail, Zenith Wholesale), separate DB per tenant, JWT login (`backend/security.py`, `backend/app.py` `/api/login`). 24 demo users, password `Demo@123` (README). |
| 2 | Multiple roles with role-based data permissions | ✅ | Admin / Sales / Purchase / Viewer. Read + write matrix in `backend/permissions.py`; permission table in README. |
| 3 | Natural-language AI questions over sales, purchases, vendors, inventory | ✅ | AI Copilot page + `POST /api/ask`; 16 allowlisted tools in `backend/tools.py` (summaries, top customers, vendor spend, low stock, monthly/category trends, receivables/payables, reorder suggestions, margins) with date filters, chat history and suggestions. |
| 4 | Backend-enforced tenant isolation and RBAC (not frontend-only) | ✅ | Tenant + role come only from verified JWT claims; tenant DB chosen from server-side allowlist; every endpoint and AI tool re-checks role in `run_tool()` / route guards. Client-supplied `tenant_id`/`role` are ignored (tested). |
| 5 | Secure SQL/MySQL (or documented equivalent), API integration, LLM/RAG or tool/function-calling | ✅ | Parameterized hand-written SQL, allowlisted tables/columns, clamped LIMIT, no LLM-generated SQL. Claude tool/function-calling via env (`ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `MODEL`) with offline-parser fallback. MySQL 8 `schema.sql` + `seed_data.sql` + `docker-compose.yml`; runnable prototype mirrors DB-per-client with one SQLite file per tenant (documented equivalent). REST API documented in README. |
| 6 | Simple dashboard/report-style frontend with data-backed results | ✅ Exceeded | Full ERP frontend: Dashboard (KPI cards, monthly/category charts, alerts), Reports page (16 tools + CSV export), plus Sales/Purchase Orders, Customers, Vendors, Products, Inventory, Users, Audit, Settings, Profile, Help pages. |
| 7 | Automated negative security tests | ✅ | 32 tests (`tests/test_security.py`, `tests/test_ai_selector.py`, `tests/test_erp.py`): cross-tenant record/CRUD/search access, role violations via REST and AI, viewer aggregate-only, sensitive-column absence, tampered JWT, prompt injection, SQL injection, unauthenticated access, user-enumeration, deactivated-user login, prototype-DB migration. Run: `python -m pytest tests/ -v` → 32 passed. |
| 8 | Setup instructions, synthetic seed data, architecture/security notes | ✅ | README quick start, `candidate_instructions.md` (run + 10-minute demo script + code inspection order), synthetic seed (per tenant: 24 customers, 23 vendors, 32 products, 72 sales orders, 60 purchase orders, line items, payments, stock movements, notifications), `docs/architecture-security.md`. |
| — | `schema.sql` | ✅ | MySQL 8: identity DB + one DB per client (acme/nova/zenith), all ERP tables, per-tenant DB-user grant guidance. |
| — | `seed_data.sql` | ✅ | Full synthetic dataset for all 3 tenants + 24 users (PBKDF2 hashes only), INSERT IGNORE, re-runnable. |
| — | `test_scenarios.md` | ✅ | 27 scenarios mapped to automated tests + manual UI scenarios. |
| — | `README.md` | ✅ | Setup, demo users, Claude enablement, tests, API, permission matrix, MySQL mode, structure, security highlights. |
| — | `candidate_instructions.md` | ✅ | Evaluator run instructions, demo script, code-tour order, test command. |
| — | Source code + setup instructions | ✅ | `backend/` (FastAPI), `frontend/index.html`, `requirements.txt`, `.env.example`, `.vscode/launch.json` (F5). |
| — | Sufficient demo identities/roles and sales/purchase/vendor/inventory data | ✅ Exceeded | 24 users (8/tenant: 2 per role); per-tenant data volumes above, Jun–Dec 2026. |
| — | Explain identity/tenant propagation | ✅ | `docs/architecture-security.md` §2. |
| — | Explain backend authorization | ✅ | §3 (RBAC, column-level control, cross-tenant 404). |
| — | Explain query generation/validation | ✅ | §4 (tool catalogue, typed/clamped args, no LLM SQL). |
| — | Explain SQL safety | ✅ | §6 (parameterization, allowlists, security headers, secrets via env). |
| — | Explain prompt-injection / data-leakage safeguards | ✅ | §5 (data minimisation to LLM, guard, re-authorization, grounded answers, audit). |
| — | Explain deployment assumptions | ✅ | §7 (prototype vs production mapping, assumptions, known limits). |
| — | Conceptually compatible with Angular + Spring Boot + MySQL per client; Python/FastAPI allowed for AI | ✅ | Same REST contract for Angular; security/service layer maps 1:1 to Spring Boot/Spring Security; MySQL DB-per-client schema provided; AI service is Python/FastAPI as permitted. Mapping table in §7. No LLM vendor mandated — Claude via env, offline fallback, vendor-swappable tool boundary. |

## Honest notes for the evaluator

- The runnable demo uses one SQLite file per tenant as the documented
  equivalent of MySQL-per-client so it runs anywhere with no install;
  `schema.sql`/`seed_data.sql`/`docker-compose.yml` provide the MySQL 8
  version with identical tables and data. The app code does not yet
  connect to a live MySQL server.
- Angular/Spring Boot are not re-implemented; compatibility is via the
  documented REST contract and production mapping (§7), per the brief's
  "conceptually compatible" wording and FastAPI allowance.
- RAG is intentionally not used: ERP data is structured, so reviewed
  tool/function-calling is safer and exact (the brief allows either).

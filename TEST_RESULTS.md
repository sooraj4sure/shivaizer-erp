# Test Results

Command: `python -m pytest tests/ -v`  (AI_MODE=offline, no API key needed)
Result: **32 passed** (17 security/API + 4 Claude-selector + 11 full-ERP tests)

Covered: login for demo users across 3 tenants, tenant isolation
(record IDs, dashboards, client-supplied tenant_id, natural-language
other-tenant requests, cross-tenant CRUD/search), RBAC for
Sales/Purchase/Viewer via REST and AI questions, sensitive-column
absence, audit-log scoping, unauthenticated access,
wrong-password/user-enumeration, tampered JWT tenant/role, prompt
injection, SQL injection, unknown tools, Claude tool-selection
allowlisting/argument filtering (mocked HTTP), customer CRUD,
sales-order lifecycle with stock deduction and payments, purchase
restocking and stock adjustment, admin user management and
deactivation, settings/search/CSV export/notifications, AI monthly /
receivables / reorder tools with date filters, chat history,
change password, and third-tenant (Zenith) isolation.

Also verified live on Windows/VS Code by the user: 21/21 prototype
tests passed and live Claude AI mode confirmed via /health.

"""FastAPI application: HTTP adapter over the security core.

Production mapping: this layer corresponds to Spring Boot controllers +
Spring Security filter chain; backend/security.py, permissions.py and
tools.py correspond to the service/authorization layer and port as-is.
The Angular frontend consumes exactly these endpoints.

Run:  uvicorn backend.app:app --reload --port 8000
"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .ai import format_answer, guard_refusal, select_tool
from .database import TENANTS, Database
from .permissions import can_read_record
from .security import AuthError, Principal, issue_token, verify_password, verify_token
from .routes import register_routes
from .tools import Forbidden, run_tool

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "index.html"


def _load_dotenv() -> None:
    """Load KEY=VALUE pairs from a local .env (project root) if present,
    so VS Code / terminal runs pick up ANTHROPIC_API_KEY etc. without
    exporting manually. Existing environment variables win. The .env
    file itself is gitignored and never shipped."""
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

RECORD_TABLES = {  # allowlist: URL kind -> (table, columns). Never user-built SQL.
    "customers": ("customers", "id, name, city, email"),
    "vendors": ("vendors", "id, name, city, email"),
    "products": ("products", "id, sku, name, category, selling_price"),
    "sales_orders": ("sales_orders", "id, customer_id, order_date, status, total"),
    "purchase_orders": ("purchase_orders", "id, vendor_id, order_date, status, total"),
}


class LoginRequest(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=500)
    # NOTE: no tenant_id/role fields exist here. Even if a client sends
    # them, Pydantic ignores unknown fields and the server uses only the
    # verified JWT claims. A test proves this.


def create_app(data_dir: str | Path | None = None) -> FastAPI:
    db = Database(data_dir or os.environ.get("ERP_DATA_DIR", "data"))
    app = FastAPI(title="Shivaizer ERP AI Copilot (prototype)")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------ auth dep
    def current_user(authorization: str | None = Header(default=None)) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Authentication required")
        try:
            return verify_token(authorization[7:], set(TENANTS))
        except AuthError as exc:
            raise HTTPException(401, str(exc)) from None

    # -------------------------------------------------------------- routes
    @app.get("/health")
    def health():
        return {"status": "ok", "ai_mode": "claude" if os.environ.get("ANTHROPIC_API_KEY")
                and os.environ.get("AI_MODE", "auto").lower() != "offline"
                else "offline-parser"}

    @app.get("/")
    def index():
        return FileResponse(FRONTEND)

    @app.post("/api/login")
    def login(body: LoginRequest):
        with db.identity() as conn:
            row = conn.execute(
                "SELECT u.*, t.name AS tenant_name FROM users u"
                " JOIN tenants t ON t.id = u.tenant_id WHERE u.email = ?",
                (body.email.strip().lower(),),
            ).fetchone()
        # Same error for unknown email and wrong password (no user enum).
        if (row is None or not row["is_active"]
                or not verify_password(body.password, row["password_hash"])):
            db.audit(body.email, "-", "-", "login", "failed login", False)
            raise HTTPException(401, "Invalid email or password")
        principal = Principal(row["id"], row["email"], row["display_name"],
                              row["tenant_id"], row["tenant_name"], row["role"])
        db.audit(principal.email, principal.tenant_id, principal.role,
                 "login", "login succeeded", True)
        return {
            "access_token": issue_token(principal),
            "token_type": "bearer",
            "user": {"email": principal.email, "name": principal.display_name,
                     "tenant_id": principal.tenant_id,
                     "tenant_name": principal.tenant_name, "role": principal.role},
        }

    @app.get("/api/me")
    def me(user: Principal = Depends(current_user)):
        return {"email": user.email, "name": user.display_name,
                "tenant_id": user.tenant_id, "tenant_name": user.tenant_name,
                "role": user.role}

    @app.get("/api/dashboard")
    def dashboard(user: Principal = Depends(current_user)):
        """Role-filtered KPI cards. Fields a role may not see are absent
        from the JSON, not merely hidden by the frontend."""
        cards: dict = {"tenant_name": user.tenant_name, "role": user.role}
        with db.tenant(user.tenant_id) as conn:
            for tool, key in [("sales_summary", "sales"),
                              ("purchase_summary", "purchases"),
                              ("inventory_summary", "inventory"),
                              ("low_stock_items", "low_stock")]:
                try:
                    cards[key] = run_tool(conn, user, tool, {"limit": 5})
                except Forbidden:
                    pass  # card omitted entirely for this role
            charts = {}
            for tool, key in [("sales_by_month", "sales_by_month"),
                              ("purchase_by_month", "purchases_by_month"),
                              ("sales_by_category", "sales_by_category")]:
                try:
                    charts[key] = run_tool(conn, user, tool, {"limit": 12})
                except Forbidden:
                    charts[key] = []
            cards["charts"] = charts
            alerts = []
            for row in cards.get("low_stock", []):
                alerts.append({"type": "low_stock", "severity": "warning",
                               "title": "Low stock",
                               "detail": f"{row['product_name']}: {row['quantity']} left"})
            for tool, label in [("outstanding_receivables", "Receivables outstanding"),
                                ("outstanding_payables", "Payables outstanding")]:
                try:
                    rows = run_tool(conn, user, tool, {"limit": 5})
                    if rows:
                        total = sum(r["outstanding"] for r in rows)
                        alerts.append({"type": tool, "severity": "info",
                                       "title": label,
                                       "detail": f"₹{total:,.0f} across {len(rows)} parties"})
                except Forbidden:
                    pass
            cards["alerts"] = alerts
        with db.identity() as conn:
            cards["recent_activity"] = [dict(r) for r in conn.execute(
                "SELECT ts,user_email,action,detail,allowed FROM audit_log"
                " WHERE tenant_id=? ORDER BY id DESC LIMIT 8",
                (user.tenant_id,)).fetchall()] if user.role == "admin" else []
        return cards

    @app.get("/api/reports/{tool}")
    def report(tool: str, limit: int = 5, user: Principal = Depends(current_user)):
        with db.tenant(user.tenant_id) as conn:
            try:
                rows = run_tool(conn, user, tool, {"limit": limit})
            except Forbidden as exc:
                db.audit(user.email, user.tenant_id, user.role,
                         "report", f"denied tool={tool}", False)
                raise HTTPException(403, str(exc)) from None
        db.audit(user.email, user.tenant_id, user.role,
                 "report", f"tool={tool} rows={len(rows)}", True)
        return {"tool": tool, "tenant_name": user.tenant_name, "rows": rows}

    @app.get("/api/records/{kind}/{record_id}")
    def record(kind: str, record_id: int, user: Principal = Depends(current_user)):
        if kind not in RECORD_TABLES:
            raise HTTPException(404, "Record not found")
        if not can_read_record(user.role, kind):
            db.audit(user.email, user.tenant_id, user.role,
                     "record", f"denied kind={kind} id={record_id}", False)
            raise HTTPException(403, "Your role does not have access to this data")
        table, columns = RECORD_TABLES[kind]
        # Products: cost_price is admin-only, so it is never selected here.
        if kind == "products" and user.role == "admin":
            columns += ", cost_price"
        with db.tenant(user.tenant_id) as conn:
            row = conn.execute(
                f"SELECT {columns} FROM {table} WHERE id = ?", (record_id,)
            ).fetchone()
        if row is None:
            # Includes cross-tenant IDs: they simply do not exist in this
            # tenant's database. 404 leaks nothing about the other tenant.
            raise HTTPException(404, "Record not found")
        return {"kind": kind, "record": dict(row)}

    @app.post("/api/ask")
    def ask(body: AskRequest, user: Principal = Depends(current_user)):
        refusal = guard_refusal(body.question, user)
        if refusal:
            db.audit(user.email, user.tenant_id, user.role,
                     "ask", f"guard refusal: {body.question}", False)
            return JSONResponse(status_code=403, content={
                "answer": refusal, "tool": None, "rows": [], "refused": True})

        selected, selector = select_tool(body.question)
        if selected is None:
            return {"answer": "I can answer questions about sales, top customers, "
                              "purchases, vendor spend, inventory and low stock "
                              "for your company. Please rephrase your question.",
                    "tool": None, "rows": [], "selector": selector}
        tool, args = selected
        with db.tenant(user.tenant_id) as conn:
            try:
                rows = run_tool(conn, user, tool, args)
            except Forbidden as exc:
                db.audit(user.email, user.tenant_id, user.role,
                         "ask", f"denied tool={tool}: {body.question}", False)
                return JSONResponse(status_code=403, content={
                    "answer": str(exc) + ".", "tool": tool, "rows": [],
                    "refused": True, "selector": selector})
        db.audit(user.email, user.tenant_id, user.role,
                 "ask", f"tool={tool} selector={selector}: {body.question}", True)
        answer = format_answer(tool, rows, user.tenant_name)
        with db.identity() as conn:
            conn.execute(
                "INSERT INTO chat_messages (user_email,tenant_id,question,answer,tool)"
                " VALUES (?,?,?,?,?)",
                (user.email, user.tenant_id, body.question, answer, tool))
        return {"answer": answer,
                "tool": tool, "rows": rows, "selector": selector,
                "tenant_name": user.tenant_name}

    @app.get("/api/audit")
    def audit(user: Principal = Depends(current_user)):
        if user.role != "admin":
            raise HTTPException(403, "Your role does not have access to this data")
        with db.identity() as conn:
            rows = conn.execute(
                "SELECT ts, user_email, role, action, detail, allowed"
                " FROM audit_log WHERE tenant_id = ? ORDER BY id DESC LIMIT 50",
                (user.tenant_id,),
            ).fetchall()
        return {"rows": [dict(r) for r in rows]}

    register_routes(app, db, current_user)
    return app


app = create_app()

"""Vercel serverless entrypoint.

vercel.json rewrites every request to /api/index?__path=<original>.
Without __path, FastAPI would see the literal path /api/index for
every request (which matches the authenticated /api/{entity} route,
hence "Authentication required" on / and /health). The ASGI wrapper
below restores the original path before FastAPI routing.

SQLite note: Vercel's filesystem is read-only except /tmp, and /tmp is
ephemeral per instance. Demo databases live in /tmp and are re-seeded
on cold start; hosted-demo writes do not persist permanently.
Production should use MySQL (schema.sql).
"""
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("ERP_DATA_DIR", "/tmp/shivaizer-data")

from backend.app import app as _fastapi_app  # noqa: E402


async def app(scope, receive, send):
    if scope.get("type") in ("http", "websocket"):
        query = parse_qsl(scope.get("query_string", b"").decode("latin-1"),
                          keep_blank_values=True)
        original = [v for k, v in query if k == "__path"]
        if original:
            scope = dict(scope)
            scope["path"] = "/" + unquote(original[0]).lstrip("/")
            scope["raw_path"] = scope["path"].encode("utf-8")
            scope["query_string"] = urlencode(
                [(k, v) for k, v in query if k != "__path"]).encode("latin-1")
    await _fastapi_app(scope, receive, send)

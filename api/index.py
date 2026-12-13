"""Vercel serverless entrypoint.

Vercel imports `app` (the FastAPI ASGI application) from this file.
All routes are rewritten here by vercel.json, so the same app serves
the frontend at / and the REST API at /api/*.

SQLite note: Vercel's filesystem is read-only except /tmp, and /tmp is
ephemeral per instance. The demo databases therefore live in /tmp and
are re-seeded on cold start; writes made in the hosted demo do not
persist permanently. Production should use MySQL (schema.sql).
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("ERP_DATA_DIR", "/tmp/shivaizer-data")

from backend.app import app  # noqa: E402,F401

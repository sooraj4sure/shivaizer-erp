# Deploy on Vercel via GitHub

This project is Vercel-ready: `api/index.py` exposes the FastAPI app as
a Python serverless function and `vercel.json` rewrites every route to
it (passing the original path as `__path`, which `api/index.py`
restores before FastAPI routing), so `/` serves the animated
frontend and `/api/*` serves the API.

## 1. Push to GitHub (PowerShell, inside the project folder)

First create an empty repository on github.com (private recommended —
the README contains demo credentials). Do NOT add a README/.gitignore
on GitHub; this project already has them. Then:

```powershell
git init
git add .
git status
git commit -m "Shivaizer ERP AI Copilot - full multi-tenant ERP"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/shivaizer-erp-copilot.git
git push -u origin main
```

Before committing, confirm `git status` does NOT list `.env`, `.venv/`
or `data/` — they are gitignored. Your Claude API key must never go
to GitHub; it is set only in Vercel (step 3).

## 2. Import into Vercel

1. vercel.com → **Add New → Project** → import the GitHub repo.
2. Framework Preset: **Other**. Root Directory: `./` (project root,
   the folder containing `vercel.json` and `requirements.txt`).
3. Build Command / Output Directory: leave empty/default.
4. Add the environment variables below, then **Deploy**.

## 3. Environment variables (Vercel → Settings → Environment Variables)

| Name | Value |
|---|---|
| `ANTHROPIC_API_KEY` | your Claude API key (secret, Vercel only) |
| `ANTHROPIC_BASE_URL` | `https://api.mwapi.dev` |
| `MODEL` | `claude-haiku-5-5` |
| `JWT_SECRET` | any long random string (not the dev default) |
| `ERP_DATA_DIR` | `/tmp/shivaizer-data` |
| `AI_MODE` | `auto` (optional — this is already the default; never `offline` on Vercel, that forces Claude off) |

Without `ANTHROPIC_API_KEY` the Copilot still works via the offline
parser. After changing env vars, redeploy (Deployments → ⋯ → Redeploy).

## 4. Verify

- Open the deployment URL → login page with demo users (Demo@123).
- Open `https://YOUR-APP.vercel.app/health` →
  `{"status":"ok","ai_mode":"claude"}`.
- Every later `git push` to `main` auto-deploys to production;
  pushes to other branches get preview URLs.

## Important limitation (say this honestly in the demo)

Vercel is serverless: the filesystem is read-only except ephemeral
`/tmp`. The SQLite tenant databases are created and seeded in `/tmp`
on cold start, so the hosted demo works fully, but data created
online (new orders/users) can reset when the instance recycles and
is not shared across instances. For permanent data, run the backend
on a normal server/VM or connect the MySQL schema (`schema.sql` +
`seed_data.sql`) — that is the documented production path.

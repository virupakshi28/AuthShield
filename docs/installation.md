# Installation

## Local development

Requirements: Python 3.11+, Node.js 20+, and npm.

From the project root in PowerShell:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r backend\requirements.txt
$env:DATABASE_URL = "sqlite:///./authshield.db"
$env:CORS_ORIGINS = "http://localhost:5173"
py -m uvicorn app.main:app --app-dir backend --reload
```

In another terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. The API listens at `http://localhost:8000`; Alembic applies migrations at startup.

## Docker Compose

Copy `.env.example` to `.env`. Replace `JWT_SECRET` and `POSTGRES_PASSWORD` with unique random values before starting services. Use URL-safe characters in `POSTGRES_PASSWORD` because the value is embedded in `DATABASE_URL`.
The vulnerable lab flags remain false and `LAB_MODE_ENABLED=false` in Compose. Do not enable lab mode outside an isolated local exercise.

```powershell
Copy-Item .env.example .env
docker compose config --quiet
docker compose up --build -d
```

The dashboard is available at `http://localhost:8080` and API docs at `http://localhost:8000/docs`. Compose binds both services to loopback and stores database files in the named `postgres_data` volume. Vulnerable labs are disabled.

Useful operations:

```powershell
docker compose ps
docker compose logs -f backend
docker compose down
```

`docker compose down` preserves the database volume. To intentionally remove database contents, use `docker compose down -v` only after taking a backup and confirming the data can be discarded.

## Operator account

Register through the dashboard with a valid email and a password of at least 12 characters, then promote the account locally:

```powershell
$env:PYTHONPATH = "backend"
py -m app.cli promote-admin person@example.com
```

Run this command from the project root with the same `DATABASE_URL` used by the API. Do not expose a user-controlled role promotion feature.

# AuthShield

AuthShield is a local-first API security engineering lab. It combines a FastAPI service, a React dashboard, protected and intentionally vulnerable object-access examples, audit events, and an OpenAPI-driven read-only security scanner.

> **Project status:** portfolio-ready educational security tool. AuthShield is not production-certified and is not a general-purpose internet scanner.

![AuthShield sign-in screen](docs/screenshots/authshield-login.png)

## Safety boundary

The scanner accepts an OpenAPI 3.0/3.1 JSON document supplied by an authenticated user (it never fetches a spec from a URL). The operator must affirm authorization and provide a scope note. Targets remain loopback-only even with that affirmation: plain HTTP, loopback IPs/hostnames only, and ports 80, 8000, 8080, or 5173. DNS hostnames are resolved and pinned to a loopback address. Redirects are never followed and proxy environment variables are ignored.

All documented operations and HTTP methods are inventoried. Only `GET` operations are probed, with a hard cap of 20 GET operations; `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, and `OPTIONS` are recorded as skipped, so a scan does not submit mutations. A scan is bounded to 50 discovered operations and a 512 KB specification. GET response sampling stops at 64 KB. Optional rate-limit verification makes at most three GET requests, 200 ms apart, and reports a potential issue (not a confirmed vulnerability) if none receives HTTP 429. OpenAPI `servers` values are ignored; the operator-entered loopback base URL is authoritative.

The per-request timeout is configurable with `SCANNER_TIMEOUT_SECONDS` (default 5 seconds).

Bearer credentials are supplied for the scan run only and are not written to scan history, findings, audit logs, or evidence. Evidence stores the endpoint template, status, selected security headers, and a bounded body length; response bodies and hashes are not persisted. Request/response evidence excludes authorization and cookie headers. BOLA testing is opt-in and requires two distinct controlled-account tokens plus explicit confirmation that the selected object belongs to the owner account. Identical successful owner/other responses are classified as confirmed; ambiguous responses remain potential findings.

## Run locally

Requires Python 3.11+ and Node.js 20+. The backend defaults to SQLite for quick evaluation; PostgreSQL is supported through `DATABASE_URL`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
uvicorn app.main:app --app-dir backend --reload
```

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Visit `http://localhost:5173`, create an account, and sign in. Users can run scans and view their own scan history, findings, and reports. Moderators can access scans with an owner, while Admins can access all scans, including legacy ownerless scans. Endpoint inventory and aggregate dashboard analytics remain restricted to Admins and Moderators. The dashboard's OpenAPI scanner accepts pasted JSON or a `.json` file, supports optional primary and alternate bearer tokens, controlled-account BOLA cases, and a selected low-volume rate-limit check. Never make role assignment user-controlled in production.

The intentionally vulnerable BOLA and SQL injection examples are disabled by default. To enable either only for local lab work, set `LAB_MODE_ENABLED=true` and also set `$env:ENABLE_VULNERABLE_LABS = "true"` and/or `$env:ENABLE_SQL_INJECTION_LAB = "true"` in the backend terminal before starting Uvicorn. Startup rejects vulnerable lab flags unless lab mode is explicitly enabled. SQL injection demonstrations query only three fixed synthetic rows in a separate in-memory SQLite database. Docker Compose explicitly keeps lab mode and both vulnerable labs disabled.

Rate limiting is configured with `RATE_LIMIT_GLOBAL_LIMIT`, `RATE_LIMIT_WINDOW_SECONDS`, and a JSON `RATE_LIMIT_RULES_JSON` mapping endpoint keys (for example `POST /api/auth/login`) to `limit` and `window_seconds`. It defaults to a global API budget, a stricter login/register limit, and a dedicated authenticated probe route. Excess requests return HTTP 429 with `Retry-After`, and each rejected request is written to the security audit log. `RATE_LIMIT_BACKEND=memory` is available for local development. Set `RATE_LIMIT_BACKEND=redis` and `RATE_LIMIT_REDIS_URL` for atomic shared counters across workers or replicas. Forwarded client identity is accepted only from networks listed in `TRUSTED_PROXY_CIDRS`; Docker Compose defaults to the Docker private network range and Nginx supplies `X-Forwarded-For`.

To grant scanner access to a registered local account using the included operator command:

```powershell
$env:PYTHONPATH = "backend"
py -m app.cli promote-admin person@example.com
```

Run the command from the project root and use the same environment/database URL as the API service.

### Production-style Docker Compose

Copy `.env.example` to `.env`, replace both secrets with random values, then run:

```powershell
docker compose up --build
```

The dashboard is at `http://localhost:8080`; the API documentation is at `http://localhost:8000/docs`. Services bind to host loopback by default. PostgreSQL data is persisted in the `postgres_data` volume; vulnerable labs remain disabled. The backend image runs as a non-root user and includes Alembic migrations; the frontend is built as static assets and served by Nginx.

For frontend development with the containerized database/backend, set `CORS_ORIGINS=http://localhost:5173` in `.env`, start only `db` and `backend` with `docker compose up --build db backend`, then run Vite from `frontend` using `npm ci` and `npm run dev`. Restore `CORS_ORIGINS=http://localhost:8080` for the production-style frontend.

See [installation](docs/installation.md), [configuration](docs/configuration.md), [usage](docs/usage.md), and the [security testing guide](docs/security-testing.md) for detailed procedures.

## Current architecture

```text
frontend/                 React + Vite dashboard
backend/app/core/         Settings and environment configuration
backend/app/models.py     SQLAlchemy users, lab resources, synthetic SQL rows, scans, findings, audit logs
backend/app/security.py   bcrypt password hashes, JWT validation, role dependencies
backend/app/routes.py     Authentication, labs, scanner API, ownership-checked scan history and reports
backend/app/ai_service.py Optional local Ollama report narratives and scan assistant
backend/app/rate_limiting.py Sliding-window limits and 429 audit events
backend/migrations/       Alembic schema revisions
backend/app/scanner/      OpenAPI parsing, loopback validation, bounded scan engine
frontend/src/components/ OpenAPI scanner, rate-limiting and SQL lab dashboard
backend/tests/            API security regression tests
docker-compose.yml        PostgreSQL + non-root API + production-built frontend
```

Alembic manages the schema. Application startup upgrades to the latest revision, and the initial idempotent revision adopts databases created by the original `create_all` startup while preserving their tables and rows. Migration commands can also be run explicitly:

```powershell
python -m alembic -c backend\alembic.ini upgrade head
python -m alembic -c backend\alembic.ini downgrade -1
```

Downgrading the initial revision removes the schema tables created by that migration. On a fresh database this includes all AuthShield tables and data; when adopting an older database, pre-existing tables and rows are retained. Back up the database before rollback. Future revisions should use additive, reviewed upgrade/downgrade operations.

## OpenAPI scan workflow

1. Sign in with an account that can access the desired scan. Promote a local operator account to Admin only when privileged analytics or operator functions are needed.
2. Open **OpenAPI security scan**.
3. Paste or select an OpenAPI 3.0/3.1 JSON file, enter a loopback base URL (for example `http://127.0.0.1:8000`), and affirm the authorization checkbox with a scope note.
4. Optionally enter a bearer token. For BOLA testing, enter a second controlled account token, a protected GET path template, concrete path parameters for an owner-owned test resource, and confirm the two account/resource attestations.
5. Optionally select one static GET path for the bounded three-request rate-limit check.
6. Review discovered/skipped operations, anonymous/authenticated status codes, finding confidence, remediation, and redacted evidence in the dashboard. Download the accessible scan's PDF or JSON report; the UI and report headings show its user-specific number while requests use the internal scan ID. Scan history and findings are persisted in SQLAlchemy.

The scanner samples path-parameter values only from OpenAPI examples/defaults. Operations without examples are inventoried but not probed unless a BOLA case explicitly supplies values. It does not resolve `$ref` schemas for request generation, fuzz parameters, send request bodies, test OAuth flows, or validate complete JSON Schema conformance. Its response checks cover documented status codes, JSON media/body validity, and selected security headers.

## API overview

- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`
- `POST /api/lab/resources` (authenticated resource creation)
- `GET /api/lab/vulnerable/resources/{id}` (deliberately insecure ownership check)
- `GET /api/lab/secure/resources/{id}` (owner-scoped access)
- `GET /api/lab/sql/vulnerable/search?name=...` and `/api/lab/sql/secure/search?name=...` (synthetic SQL injection comparison; separately gated)
- `GET /api/rate-limit/config`, `GET /api/rate-limit/probe` (authenticated rate-limit configuration and dashboard test)
- `POST /api/scans`, `POST /api/scans/openapi` (authenticated; explicit authorization, loopback-only targets)
- `GET /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/report.pdf`, `GET /api/scans/{id}/report.json`, `POST /api/scans/{id}/assistant` (scan-ownership checked; assistant requires local AI)
- `GET /api/endpoints`, `GET /api/dashboard/summary` (admin/moderator)
- `GET /health`

Passwords are never logged or stored in plaintext. JWTs are not persisted in audit events. Do not expose the vulnerable route or development defaults to an untrusted network.

JWT signing is restricted to HS256 with a signing secret of at least 32 bytes; validation requires both `sub` and `exp`. CORS rejects wildcard origins because credentialed cross-origin requests are enabled. API responses use no-store caching, and the dashboard/API set browser security headers.

## Tests

```powershell
cd backend
python -m pytest -q
```

The scanner tests use in-process ASGI test APIs; they do not make network calls to external hosts. Coverage includes OpenAPI parsing, auth-status checks, controlled-account BOLA, method skipping, redirect handling, security headers, JSON response validation, rate-limit evidence, authorization enforcement, confidence classification, and token redaction. Additional tests exercise actual 429/audit behavior, synthetic SQL injection versus parameterized queries, PDF/JSON report generation, role restrictions, and Alembic upgrade/rollback/database adoption.

## Project resources

- [Architecture](docs/architecture.md)
- [Installation](docs/installation.md)
- [Configuration](docs/configuration.md)
- [Usage](docs/usage.md)
- [Local AI reports and assistant](docs/ai-security-reporting.md)
- [Security testing](docs/security-testing.md)
- [Controlled BOLA demonstration](docs/demo.md)
- [Release 1.0 security review](docs/security-review.md)
- [GitHub publication checklist](docs/release-checklist.md)
- [Security policy](SECURITY.md)
- [Synthetic example JSON assessment report](docs/example-reports/example-synthetic-scan-v2.json)
- [Legacy v1 JSON report example](docs/example-reports/example-scan.json)
- [Contributing](CONTRIBUTING.md)
- [License](LICENSE)

## Current limitations

- Active checks are intentionally limited to read-only GET requests; methods with possible side effects are discovered but not executed.
- BOLA requires operator-supplied path values and controlled test-account tokens. Generic ID guessing and broad resource enumeration are not performed.
- Three spaced rate-limit probes are only a low-volume signal; not observing HTTP 429 does not prove that no rate limit exists.
- Application rate-limit counters are in memory and do not coordinate across multiple workers or replicas.
- The vulnerable SQL injection lab is intentionally exploitable, disabled by default, and restricted to a dedicated synthetic table. It must not be enabled on a network-exposed or production service.
- The initial Alembic revision adopts existing schemas without data loss, but downgrading that initial revision removes the entire schema; take a backup first.
- Users can access only their own scans and reports. Moderators can access scans with an owner, while Admins retain access to all scans, including legacy ownerless scans.
- Legacy ownerless scans have no user-specific sequence number; they are visible only to Admins and their report labels use the legacy scan ID.
- AI is disabled by default. When enabled, report narratives and the assistant use a local Ollama model only; the Compose backend cannot reach host Ollama through loopback without a separately reviewed networking design. See the [local AI guide](docs/ai-security-reporting.md).
- Finding confidence is stored as high, medium, or low. Confidence indicates strength of evidence, not severity; findings still require a human review before remediation decisions.
- Response schema validation does not resolve OpenAPI `$ref` or fully validate JSON Schema.
- No formal penetration test, production certification, TLS termination, shared multi-worker rate-limit store, token revocation, or production operational controls are included. See the [security review](docs/security-review.md) before considering any deployment.

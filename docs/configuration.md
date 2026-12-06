# Configuration

AuthShield reads settings from environment variables. `.env.example` contains safe placeholders; copy it to `.env` for Compose and replace both secrets before starting the services. Never commit `.env`.

## Core settings

| Variable | Purpose | Local default / guidance |
|---|---|---|
| `DATABASE_URL` | SQLAlchemy database connection | SQLite for local development; Compose configures PostgreSQL |
| `JWT_SECRET` | HS256 signing key | At least 32 bytes; generate a unique random value |
| `ACCESS_TOKEN_MINUTES` | JWT lifetime | 30 minutes |
| `CORS_ORIGINS` | Allowed browser origins | `http://localhost:5173` for Vite or `http://localhost:8080` for Compose |
| `ENABLE_VULNERABLE_LABS` | Enables the intentionally vulnerable BOLA endpoint | `false`; enable only for an isolated local exercise |
| `ENABLE_SQL_INJECTION_LAB` | Enables both synthetic SQL demonstrations | `false`; never enable on an exposed service |

Generate development secrets in PowerShell:

```powershell
py -c "import secrets; print(secrets.token_urlsafe(48))"
```

Set the returned value as `JWT_SECRET`; do not use the example placeholder. Compose also requires a unique `POSTGRES_PASSWORD`. Use URL-safe characters because Compose inserts the password into `DATABASE_URL`.

## Scanner controls

| Variable | Purpose | Default |
|---|---|---|
| `ALLOWED_SCANNER_HOSTS` | Additional permitted loopback hostnames | `localhost,127.0.0.1,::1` |
| `SCANNER_TIMEOUT_SECONDS` | Per-request timeout | `5` |

The scanner still enforces loopback address validation and the allowed-port list. Hostname configuration does not authorize remote IP addresses.

## Rate limiting

- `RATE_LIMIT_GLOBAL_LIMIT`: global sliding-window requests (default `120`).
- `RATE_LIMIT_WINDOW_SECONDS`: global window length (default `60`).
- `RATE_LIMIT_RULES_JSON`: JSON mapping endpoint keys such as `POST /api/auth/login` to `limit` and `window_seconds`.

The defaults include lower login and registration budgets and a three-request probe limit. The limiter is process-local; multiple workers or replicas require a shared atomic rate-limit store.

## Database and migrations

Alembic upgrades run when the API starts. Back up persistent data before any rollback. The initial migration can adopt tables from an earlier `create_all` installation; downgrading that initial revision removes tables it created on a fresh database.

## Deployment boundary

Compose binds host ports to loopback, uses environment-provided secrets, persists PostgreSQL data in a named volume, and leaves vulnerable labs disabled. This is a local demonstration setup, not a complete production deployment: add TLS termination, secrets management, centralized rate limiting, operational monitoring, backup/restore procedures, and a deployment-specific threat review before any real service use.

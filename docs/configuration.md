# Configuration

AuthShield reads settings from environment variables. `.env.example` contains safe placeholders; copy it to `.env` for Compose and replace both secrets before starting the services. Never commit `.env`.

## Core settings

| Variable | Purpose | Local default / guidance |
|---|---|---|
| `DATABASE_URL` | SQLAlchemy database connection | SQLite for local development; Compose configures PostgreSQL |
| `JWT_SECRET` | HS256 signing key | At least 32 bytes; generate a unique random value |
| `JWT_PREVIOUS_SECRETS` | Optional comma-separated previous HS256 secrets | Empty; use only during a rotation window |
| `JWT_ISSUER` | Expected JWT issuer | `authshield` |
| `JWT_AUDIENCE` | Expected JWT audience | `authshield-api` |
| `ACCESS_TOKEN_MINUTES` | JWT lifetime | 30 minutes |
| `CORS_ORIGINS` | Allowed browser origins | `http://localhost:5173` for Vite or `http://localhost:8080` for Compose |
| `ENABLE_VULNERABLE_LABS` | Enables the intentionally vulnerable BOLA endpoint | `false`; enable only for an isolated local exercise |
| `ENABLE_SQL_INJECTION_LAB` | Enables both synthetic SQL demonstrations | `false`; never enable on an exposed service |
| `LAB_MODE_ENABLED` | Secondary master switch for intentionally vulnerable labs | `false`; startup rejects lab flags unless this is `true` |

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
| `AI_ENABLED` | Enables local AI report narratives and the scan assistant | `false` |
| `AI_BASE_URL` | Loopback URL for the local Ollama HTTP API | `http://127.0.0.1:11434` |
| `AI_MODEL` | Locally installed Ollama model name; required when AI is enabled | Empty |
| `AI_TIMEOUT_SECONDS` | Maximum local model request duration | `60` |
| `AI_MAX_OUTPUT_TOKENS` | Maximum generated tokens per response | `4096` |

The scanner still enforces loopback address validation and the allowed-port list. Hostname configuration does not authorize remote IP addresses.

## Optional local AI

AI is disabled by default. To enable it for a backend running directly on the same machine as Ollama, start Ollama and install a local model, then set the following in the backend environment or `.env`:

```powershell
ollama pull llama3.2:3b
$env:AI_ENABLED = "true"
$env:AI_MODEL = "llama3.2:3b"
$env:AI_BASE_URL = "http://127.0.0.1:11434"
```

`AI_BASE_URL` must be plain HTTP on `localhost` or a loopback IP. Requests disable proxy environment variables and redirects, and model names marked as cloud models are rejected. The backend does not support hosted AI providers. Scan context is sent only to the local Ollama process; AuthShield does not send scan content to an external provider.

The AI context excludes JWTs, scan authorization notes, database/user IDs, the original OpenAPI document, raw response bodies, and request/response evidence blobs. Matching credential-shaped strings are redacted. AI is advisory: deterministic report sections remain available when AI is disabled, times out, or returns invalid content. The assistant reports provider errors rather than fabricating a response.

In the current Compose setup, `127.0.0.1` refers to the backend container, not the host. Local AI is therefore supported for a native backend process; the Compose backend cannot reach host Ollama without a separately reviewed local networking design.

## Rate limiting

- `RATE_LIMIT_GLOBAL_LIMIT`: global sliding-window requests (default `120`).
- `RATE_LIMIT_WINDOW_SECONDS`: global window length (default `60`).
- `RATE_LIMIT_RULES_JSON`: JSON mapping endpoint keys such as `POST /api/auth/login` to `limit` and `window_seconds`.

- `RATE_LIMIT_BACKEND`: `memory` for local development or `redis` for shared atomic counters.
- `RATE_LIMIT_REDIS_URL`: Redis connection URL used when the Redis backend is selected.
- `TRUSTED_PROXY_CIDRS`: comma-separated proxy networks trusted to supply `X-Forwarded-For`. Direct or untrusted peers cannot spoof this header.

The defaults include lower login and registration budgets, a three-request probe limit, and fixed per-route ceilings for report generation and assistant requests. The limiter is process-local; multiple workers or replicas require a shared atomic rate-limit store.

## Database and migrations

Alembic upgrades run when the API starts. Back up persistent data before any rollback. The initial migration can adopt tables from an earlier `create_all` installation; downgrading that initial revision removes tables it created on a fresh database.

## Deployment boundary

Compose binds host ports to loopback, uses environment-provided secrets, persists PostgreSQL data in a named volume, and leaves vulnerable labs disabled. This is a local demonstration setup, not a complete production deployment: add TLS termination, secrets management, centralized rate limiting, operational monitoring, backup/restore procedures, and a deployment-specific threat review before any real service use.

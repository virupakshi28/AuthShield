# Architecture and security boundaries

The backend uses FastAPI routes, Pydantic request/response validation, SQLAlchemy persistence, Alembic-managed schema migrations, and isolated security helpers. Optional AI functionality is isolated in `backend/app/ai_service.py`; it uses a loopback-only Ollama endpoint and does not participate in scan execution. The OpenAPI scanner is divided into:

- `backend/app/scanner/openapi.py`: bounded OpenAPI 3.0/3.1 parsing and operation discovery.
- `backend/app/scanner/safety.py`: target allowlist, loopback resolution, and address pinning.
- `backend/app/scanner/engine.py`: read-only probes, bounded response sampling, evidence redaction, and finding classification.

The React dashboard imports JSON locally, accepts short-lived test credentials, and displays persisted scan outcomes, findings and analytics, downloadable PDF/JSON assessment reports, the scan-scoped AI assistant, rate-limit events, and the isolated SQL injection lab. Users can access their own scan history, findings, reports, and assistant; Moderators can access owned scans; Admins retain access to all scans, including legacy ownerless scans.

AuthShield is an educational, local-first portfolio project. It is not production-certified; deployment limitations are described below.

## Component diagram

```mermaid
flowchart LR
    Operator[Authorized local operator] -->|HTTPS not configured; loopback HTTP| Browser[React + Vite dashboard]
    Browser -->|JWT-authenticated JSON requests| API[FastAPI application]
    API --> Auth[JWT, bcrypt, RBAC]
    API --> Routes[Auth, labs, scan, reports]
    Routes --> Models[SQLAlchemy models]
    Models --> DB[(SQLite development or PostgreSQL)]
    Routes --> Audit[Redacted audit events]
    Routes --> Scanner[OpenAPI parser and bounded scan engine]
    Scanner --> Guard[Loopback-only validation and DNS pinning]
    Guard -->|GET only; redirects/proxies disabled| Target[Explicitly authorized loopback API]
    Scanner --> Findings[Persisted operations, findings, redacted evidence]
    Findings --> Reports[Deterministic JSON and PDF reports]
    Routes --> AI[Optional evidence snapshot and output validation]
    AI -->|loopback HTTP only; redirects/proxies disabled| Ollama[Local Ollama model]
    AI --> Reports
    AI --> Assistant[Scan-scoped assistant response]
    Browser -->|Compose deployment| Nginx[Nginx static frontend and /api proxy]
    Nginx --> API
    DB --> Volume[(Persistent Compose volume)]
```

## Trust boundaries

- Authentication tokens are signed server-side JWTs using HS256, require a 32-byte minimum secret, require `sub` and `exp` claims, and are not written to audit logs.
- Passwords use bcrypt with a per-password random salt; passwords are never retrievable.
- Scan execution requires an authenticated user and an explicit authorization affirmation with an operator scope note. This is an attestation, not independent proof of third-party authorization.
- New accounts receive the least-privileged `user` role. Role promotion is an explicit local operator CLI action.
- Users can create scans and read only their own scan history, findings, reports, and assistant responses. Moderators can access all scans with an owner; Admins retain access to all scans, including ownerless legacy scans. Endpoint inventory and aggregate security analytics remain privileged.
- Report and assistant routes call the existing scan-visibility guard before processing evidence. The assistant conversation is held only in browser memory and is cleared on sign-out; no chat-history table or migration is used.
- AI is disabled by default. When enabled, AuthShield accepts only a loopback Ollama URL, disables proxies and redirects, rejects cloud-tagged models, bounds requests, redacts credential-shaped text, and validates structured output and evidence references. JWTs, authorization notes, database/user IDs, original specs, raw response bodies, and request/response evidence blobs are excluded from the model context.
- AI output is advisory and never changes persisted finding titles, severity, or evidence. Deterministic reports remain available if AI is disabled or fails; the assistant returns an explicit error on provider failure.
- Credentialed CORS rejects wildcard origins. API responses are marked `Cache-Control: no-store`; HTTP remains local-only by default and does not receive HSTS because transport is plain HTTP.
- Secure lab resource reads filter by both object id and authenticated owner id. The vulnerable counterpart is disabled by default and must be explicitly enabled for a local lab session; Compose keeps it disabled.
- SQL injection demonstration routes are separately gated by `ENABLE_SQL_INJECTION_LAB`. Both demonstrations operate only on three fixed synthetic rows in an isolated in-memory SQLite database that contains no application tables; the vulnerable route intentionally concatenates a value into SQL, while the paired route binds it as a parameter. Do not enable this lab on a production or network-exposed service.
- Rate limiting applies a global API sliding window plus configurable endpoint-specific windows and fixed ceilings for report and assistant requests. Login and registration have stricter defaults, the probe endpoint is deliberately low-volume, and rejected requests return 429/`Retry-After` and create `rate_limit.exceeded` audit events. The limiter is process-local, keyed by the direct client address, and does not trust forwarding headers; production multi-worker deployments need a shared atomic store.
- OpenAPI is supplied as JSON by the operator. Spec `servers` values are ignored and never fetched. Only the operator-entered target is used.
- Targets must use plain HTTP and resolve to loopback addresses on ports 80, 8000, 8080, or 5173. Hostnames must be in `ALLOWED_SCANNER_HOSTS`, are resolved, and the checked loopback address is pinned in the actual request URL. HTTP proxy environment variables are disabled.
- Redirects are not followed. GET operations may be probed; other discovered methods are saved as skipped. No request bodies or exploit payloads are sent.
- OpenAPI documents are limited to 512 KB and 50 discovered operations; at most 20 GET operations are actively probed. Response sampling is capped at 64 KB. Rate-limit verification is opt-in and limited to three GETs spaced 200 ms apart.
- Bearer tokens are Pydantic secret fields and are used only during the scan. They are not persisted in scan history, findings, audit logs, or evidence. Validation errors omit submitted inputs.
- Response bodies, body hashes, cookies, authorization headers, and arbitrary response headers are not persisted. Evidence includes endpoint templates, status, a small allowlist of response headers, bounded sample length, and remediation detail.
- BOLA checks require an operator-supplied path value, two controlled-account tokens, and attestations that the accounts are distinct and the object belongs to the owner account. Identical complete successful responses are confirmed; ambiguous/different results remain potential.

## Data flow

```text
React dashboard -> AuthShield bearer JWT -> scan ownership/RBAC + authorization checks
                                             -> local OpenAPI parser
                                             -> loopback validator and DNS pinning
                                             -> bounded GET probes (redirects disabled)
                                             -> SQLAlchemy scans, operations, findings, evidence
                                             -> audit event (no target credentials)
```

The `DiscoveredEndpoint`, `ScanAuthorization`, and `FindingDetails` tables persist scan inventory, authorization attestations, and finding detail. The original OpenAPI document and target tokens are not stored. Alembic migrations create the schema at startup and preserve tables/rows from existing installations.

## Check behavior and confidence

- All supported operations and common HTTP methods are inventoried. Only GET is invoked. Operations without path parameter examples are recorded as skipped unless the operator supplies concrete BOLA case parameters.
- Authentication behavior compares anonymous, primary-token, and optional alternate-token response statuses on documented protected GET operations. A public success contrary to the spec is marked **potential** because the spec may be stale or the operation may be intentionally public.
- BOLA uses only the exact operator-specified resource and test credentials. Confirmed findings require both test accounts to receive successful responses with equal complete response samples; a mismatch is potential.
- Response behavior checks documented status codes, JSON media type and valid bounded JSON, server errors, and selected security headers. It does not resolve `$ref` or fully validate JSON Schema.
- A no-429 outcome from three spaced requests is **potential**, not proof that no rate limiter exists. A 429 observed in the bounded check is saved as endpoint evidence.
- Missing selected security headers are confirmed as observed response properties. Server errors and schema/spec mismatches are potential signals requiring manual review.
- Findings include a persisted confidence level (`high`, `medium`, or `low`) separate from severity. Directly confirmed scanner observations default to high confidence; potential findings default to medium, while the low-volume rate-limit signal is low confidence. Exact duplicate findings are removed within a scan.

## Persistence

Scan histories, discovered operations, operator authorization attestations, findings, remediation text, and redacted evidence are stored in the configured SQLite/PostgreSQL database. Audit events record scan completion and rate-limit rejections without request credentials or client addresses. PDF and versioned JSON exports are generated from saved scan data and include severity distribution, scan metadata, confidence, finding details, evidence, reproduction steps, impact, and remediation.

Professional reports contain deterministic metadata, operation coverage, endpoint responses, risk distribution, evidence-linked finding analysis, observed strengths, limitations, and a prioritized remediation roadmap. An optional local model adds explanatory narrative. CVSS is explicitly not calculated because the scanner does not persist a CVSS scoring method. AI-generated report content is not persisted; each download is generated from the saved scan.

Alembic owns schema lifecycle. The initial migration uses idempotent table creation to adopt databases previously initialized with `create_all`; existing tables and rows are preserved. The next additive revision stores finding confidence. Application startup upgrades to the latest revision. Downgrading the initial revision removes tables created by that migration: this is the full schema for a fresh database, but leaves pre-existing tables and data intact for an adopted database. Back up before rollback.

## Deployment

The backend container is non-root, includes its migration files, and exposes a health check. The React bundle is built separately and served by Nginx. Compose starts PostgreSQL with persistent storage, gates API startup on database health, and gates frontend startup on API health. Host ports bind to loopback by default; secrets are read from the ignored root `.env` file and are not baked into images.

Compose is a local demonstration configuration, not a complete production deployment. It does not configure TLS, centralized secret management, shared rate-limit state, centralized observability, or disaster recovery.

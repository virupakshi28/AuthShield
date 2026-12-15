# AuthShield - Complete Project Inspection and Security Audit

Audit date: 2026-12-14
Repository: virupakshi28/AuthShield
Inspection mode: Read-only; no source files were modified or deleted.

## 1. Executive Summary

AuthShield is a substantial FastAPI and React security-testing portfolio application. It has strong baseline controls around HS256 JWT validation, bcrypt password hashing, role restrictions, loopback-only scanner targets, DNS pinning, redirect refusal, bounded GET-only scanning, parameterized SQL in the secure demonstration, and explicit report redaction. The backend has 54 passing tests, and the frontend has 2 passing utility tests plus a successful production build.

No accidental external-target scanner behavior was reproduced during this audit. Scanner tests use in-process ASGI transport and the implementation rejects non-loopback targets, disallowed ports, credentials in target URLs, queries, fragments, and redirects.

The primary confirmed implementation concerns are:

- The default JWT signing secret is process-random; omitting `JWT_SECRET` invalidates existing JWTs after every backend restart or process change.
- Compose/Nginx deployment is not fully safe for per-client rate limiting because `X-Forwarded-For` is not set or used and the application keys limits from the direct connection address, causing a shared proxy IP to aggregate multiple users.
- The vulnerable BOLA route and vulnerable SQL route are intentionally exploitable when their lab flags are enabled. They are isolated and disabled by default, but enabling them on a network-exposed service would be unsafe.

Overall readiness: **good as an isolated local educational lab, not production-ready**.

## 2. Project Architecture

- Backend: FastAPI, SQLAlchemy 2, Pydantic 2, Alembic, bcrypt, PyJWT, HTTPX.
- Database: SQLite by default and PostgreSQL via Docker Compose.
- Frontend: React 18, Vite 6, Recharts, Nginx in the container.
- Authentication: bearer JWT plus CLI-managed role promotion.
- Roles: `user`, `moderator`, `admin`.
- Scanner: in-process OpenAPI parser, loopback validator/DNS pinning, bounded GET-only HTTPX engine.
- Labs: owner-checked and intentionally vulnerable BOLA resources; synthetic vulnerable and parameterized SQL comparisons.
- Reporting: ReportLab PDF and JSON responses.
- Deployment: Docker Compose with PostgreSQL, non-root backend container, and loopback-bound host ports.

Primary backend entry points:
- [main.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/main.py)
- [routes.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/routes.py)
- [security.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/security.py)
- [scanner/engine.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/scanner/engine.py)

## 3. Complete File Inspection Coverage

The repository inventory was filtered to exclude `.git`, `.venv`, `frontend/node_modules`, generated `dist`, caches, databases, binaries, and dependency internals. **67 project-owned source/configuration/documentation files** were identified in this scope. The audit inspected the relevant backend, frontend, migration, test, Docker, environment-example, and documentation files listed below.

Inspected principal areas:

- Backend application: 17 Python modules under `backend/app`
- Migrations: 3 migration files plus `env.py`
- Backend tests: 4 test/configuration files
- Frontend source: 9 project source/configuration/test files
- Deployment/config: Docker Compose, both Dockerfiles, Nginx config, Alembic config
- Documentation: README, architecture, installation, configuration, usage, security testing, security review, demo, release checklist
- Manifest/inventory: requirements, package JSON and lockfile, `.gitignore`, `.env.example`
- Existing data/artifacts: SQLite databases were not treated as source and were not dumped or exposed

Full-dependency-directory contents under `.venv` and `frontend/node_modules` were excluded from source review. This means the audit did not claim to inspect every third-party package implementation or vendored test asset.

## 4. Backend Audit Results

| Area | Assessment |
|---|---|
| FastAPI startup | Alembic upgrade runs before serving; API metadata is registered and `/health` is public |
| Validation | Pydantic models enforce many bounds and redacted validation errors |
| Error handling | Validation details are reduced to location, message and type |
| Middleware | Security headers, CORS and per-process rate limiting are applied |
| Audit logging | Authentication, lab, scan and rate-limit events are stored |
| Database | SQLAlchemy sessions are closed reliably by dependency generators |
| Concurrency | Thread-safe SQL lab and in-memory limiter use locks; application database operations are normal request transactions |
| Unused code | No widespread unused imports or duplicate route implementations were confirmed |

The backend is cohesive and test-backed. It does not include centralized exception handling for all unexpected exceptions, but FastAPI's default 500 behavior avoids explicit server details in a normal response.

## 5. Frontend Audit Results

The React application implements login/registration, role-gated dashboards, scan history, endpoint inventory, finding filters, report downloads, scanner controls, a SQL lab, and a rate-limit probe.

Confirmed behavior:
- Successful production build.
- Bearer token stored in `localStorage`; 401 responses clear the session.
- Normal users receive labs but are denied dashboard scan data.
- React rendering escapes normal text values; no confirmed direct HTML injection sink was found.
- Report downloads create object URLs and revoke them after one second.

Potential UI issues:
- Download error handling assumes non-2xx responses are JSON.
- The dashboard utility tests are small and do not render React components or exercise API flows.
- Most component data-fetching code relies on direct fetch calls and repeated manual response parsing.

## 6. Authentication and Authorization Audit

### Confirmed controls
- Registration lowercases email and bcrypt-hashes passwords.
- Login requires a real bcrypt match.
- JWT decoding requires both `sub` and `exp` and permits only HS256.
- Protected endpoints verify an active database user, not only the claims.
- Role-restricted scan/report routes use `require_roles("admin", "moderator")`.
- New roles default to `user`.
- Admin promotion is local CLI-only.

### Finding AUTH-001 - Process-random JWT signing secret
- **Finding ID:** AUTH-001
- **Severity:** MEDIUM
- **Exact file path:** [config.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/core/config.py)
- **Function/class/component:** `Settings.jwt_secret`
- **Relevant line numbers:** 10-18 and 33-39
- **Description:** The fallback `jwt_secret` value is generated with `secrets.token_urlsafe(48)` if `JWT_SECRET` is absent.
- **Technical explanation:** Pydantic reads the environment once per process. The fallback is new for each process/settings instance, so all previously issued JWTs fail after restart or in a different worker.
- **Realistic impact:** Unexpected session invalidation, inconsistent authentication across multi-process workers, and poor availability under restarts.
- **Reproduction steps:** Start the API without `JWT_SECRET`, obtain a token, restart the API, then call `/api/auth/me` with the old token.
- **Recommended fix:** Require `JWT_SECRET` in every non-test environment and fail startup if it is unset or too short. For local SQLite defaults, document and generate a persistent local secret rather than silently using a random per-process value.
- **Status:** Confirmed by configuration logic.

### Finding AUTH-002 - JWT revocation and recovery are absent
- **Finding ID:** AUTH-002
- **Severity:** MEDIUM
- **Exact file path:** [security.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/security.py)
- **Function/class/component:** `create_access_token`, `get_current_user`
- **Relevant line numbers:** 23-58
- **Description:** JWTs contain only `sub`, `role`, and `exp`; there is no `iat`, `jti`, issuer/audience check, denylist, refresh token, or logout invalidation mechanism.
- **Technical explanation:** A valid token remains usable until expiry, even after account changes or operator logout.
- **Realistic impact:** Stolen or leaked tokens cannot be revoked immediately.
- **Reproduction steps:** Obtain a token, then change or delete the account; deletion invalidates only because `/auth/me` re-fetches the user, but the token remains cryptographically valid until expiry if a user record is recreated with the same ID.
- **Recommended fix:** Add `jti`, `iat`, issuer/audience claims, short lifetimes, refresh/rotation, and server-side revocation for production use.
- **Status:** Suspected operational limitation; confirmed that no revocation mechanism exists.

### Finding AUTH-003 - Registration and login behavior are limited
- **Finding ID:** AUTH-003
- **Severity:** LOW
- **Exact file path:** [schemas.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/schemas.py), [routes.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/routes.py)
- **Function/class/component:** `RegisterRequest.password`, `register`, `login`
- **Relevant line numbers:** schemas 10-20; routes 52-86
- **Description:** Passwords require only 12 bytes/characters and an upper 128-character input limit; there is no breached-password, MFA, account lockout, or recovery workflow.
- **Technical explanation:** The bcrypt implementation is sound, but minimum-length-only policy may accept weak high-entropy-low or repetitive passwords.
- **Realistic impact:** Credential guessing or reuse remains possible, though login and registration are individually rate-limited.
- **Recommended fix:** Apply a documented password policy, breached-password checking, MFA, account recovery, and optional lockout independent of the limiter.
- **Status:** Confirmed behavior; risk is potential.

## 7. API Scanner Security Audit

### Confirmed controls
- The scanner only fetches the operator-supplied loopback base URL.
- `http` is mandatory; credentials, query strings, fragments and disallowed ports are rejected.
- Numeric and hostname targets are checked for loopback addresses.
- DNS answers are resolved and only the pinned loopback address is placed in the actual URL.
- Proxy environment variables are disabled and redirects are not followed.
- Only GET operations are invoked, with a 20-operation active budget and 50-operation parser budget.
- Response sampling is capped at 64 KB.
- OpenAPI documents are capped at 512 KB and 50 operations.
- Bearer tokens are Pydantic secrets and are redacted or omitted from persisted evidence.

### Finding SCAN-001 - Scanner safety is strong but not fully equivalent to network isolation
- **Finding ID:** SCAN-001
- **Severity:** MEDIUM
- **Exact file path:** [safety.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/scanner/safety.py)
- **Function/class/component:** `validate_loopback_target`
- **Relevant line numbers:** 9-38
- **Description:** The safety boundary prevents external network destinations under normal URL parsing but assumes any loopback address is safe.
- **Technical explanation:** Loopback addresses can expose host services, containers, Unix/network bridges, or adjacent local processes. Restriction is based on address class and a fixed port allowlist, not an application allowlist or target fingerprint.
- **Realistic impact:** An authorized operator could unintentionally probe a local service beyond the intended application, although external targets are rejected.
- **Reproduction steps:** With explicit authorization, submit a loopback address on an allowed port that belongs to a different local service.
- **Recommended fix:** Add an operator-specified target allowlist or runtime target identity check, and consider Unix process/container isolation for deployment.
- **Status:** Potential risk requiring further verification.

### Finding SCAN-002 - No timeout on DNS resolution
- **Finding ID:** SCAN-002
- **Severity:** LOW
- **Exact file path:** [safety.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/scanner/safety.py)
- **Function/class/component:** `validate_loopback_target`
- **Relevant line numbers:** 25-29
- **Description:** `socket.getaddrinfo()` is synchronous and has no application-level DNS timeout.
- **Technical explanation:** A problematic resolver or host configuration could delay a request thread and consume a scanner slot.
- **Realistic impact:** Local denial of service or slow scan handling.
- **Recommended fix:** Add resolver timeout/caching or perform resolution outside the request worker.
- **Status:** Suspected reliability risk.

No confirmed SSRF, redirect-follow, external network, or method-side-effect bypass was found.

## 8. BOLA/IDOR Audit

The secure `/lab/secure/resources/{resource_id}` route filters by both ID and owner. The vulnerable route deliberately skips owner filtering.

### Finding BOLA-001 - Intentional BOLA lab bypass
- **Finding ID:** BOLA-001
- **Severity:** HIGH
- **Exact file path:** [routes.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/routes.py)
- **Function/class/component:** `vulnerable_resource`
- **Relevant line numbers:** 86-101
- **Description:** When `ENABLE_VULNERABLE_LABS=true`, any authenticated user can retrieve any lab resource by ID.
- **Technical explanation:** The handler performs `db.get(LabResource, resource_id)` without an owner predicate.
- **Realistic impact:** Cross-user secret-note disclosure inside the enabled lab. Production exposure would be a confirmed IDOR.
- **Reproduction steps:** Create a resource as account A, authenticate as account B, call `/api/lab/vulnerable/resources/{A_resource_id}`.
- **Recommended fix:** Keep the route disabled by default and on exposed deployments; isolate it behind a dedicated lab environment and network policy.
- **Status:** Confirmed intentional vulnerability and conditionally dangerous.

The scanner BOLA implementation:
- Requires owner/alternate controlled-account attestations.
- Requires a protected GET operation and concrete path values.
- Reports equal complete successful bodies as confirmed.
- Stores only status/body-length metadata and never stores the body.

No generic resource enumeration was found.

## 9. SQL Injection Lab Audit

### Finding SQL-001 - Intentional string-concat SQL injection
- **Finding ID:** SQL-001
- **Severity:** MEDIUM
- **Exact file path:** [sql_lab.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/sql_lab.py)
- **Function/class/component:** `search`
- **Relevant line numbers:** 27-44
- **Description:** The vulnerable branch formats user input directly into an SQL statement.
- **Technical explanation:** The sink is explicit and gated by `ENABLE_SQL_INJECTION_LAB=true`, but the route will execute payloads such as `' OR '1'='1`.
- **Realistic impact:** Data exposure in the dedicated synthetic table only. It cannot directly reach application tables in the current implementation.
- **Reproduction steps:** Enable the lab, authenticate, call the vulnerable route with `unknown' OR '1'='1`, and compare it with the parameterized route.
- **Recommended fix:** Keep disabled in all non-lab deployments and never reuse this code path for application data access.
- **Status:** Confirmed intentional vulnerability, impact limited by isolation.

The secure branch uses `text(...=:name...)` with a parameter dictionary and passed 54 backend tests.

## 10. Rate Limiting Audit

Global and endpoint-specific sliding windows are implemented with locks. HTTP 429 includes `Retry-After`, and exceeded requests create audit events.

### Finding RL-001 - Docker proxy traffic shares a client limit
- **Finding ID:** RL-001
- **Severity:** MEDIUM
- **Exact file path:** [rate_limiting.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/rate_limiting.py), [nginx.conf](/C:/Users/viiru/OneDrive/Desktop/AuthShield/frontend/nginx.conf)
- **Function/class/component:** `RateLimitMiddleware.dispatch`, Nginx `/api/` proxy
- **Relevant line numbers:** rate limiter 74-112; Nginx 8-13
- **Description:** The middleware uses `request.client.host` and does not use or trust forwarded headers. Nginx proxies requests without setting `X-Forwarded-For` or `X-Real-IP`.
- **Technical explanation:** In Docker Compose, the backend sees the Nginx container as the direct client for proxied traffic, so independent browser users can consume the same per-client counters.
- **Realistic impact:** Legitimized users can be blocked by another user's traffic; an attacker cannot necessarily bypass all limits because the aggregate proxy key may be stricter, but limits are not reliably attributable.
- **Reproduction steps:** Start Compose, send requests to `/api/rate-limit/probe` through Nginx from multiple clients, and observe whether 429 counts are shared.
- **Recommended fix:** Terminate/validate proxy identity and add a trusted forwarding configuration, or use authenticated-user/API-key identity plus a shared atomic store before multiple workers are used.
- **Status:** Confirmed architectural behavior.

### Finding RL-002 - In-memory state is not horizontally scalable
- **Finding ID:** RL-002
- **Severity:** MEDIUM
- **Exact file path:** [rate_limiting.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/app/rate_limiting.py)
- **Function/class/component:** `SlidingWindowLimiter`
- **Relevant line numbers:** 13-48
- **Description:** Counters exist only in process memory.
- **Technical explanation:** Separate workers or replicas do not share state and restart clears counters.
- **Realistic impact:** Effective limits can be multiplied by worker count or bypassed by restart/load distribution.
- **Recommended fix:** Use Redis or another shared atomic store with a consistent window implementation.
- **Status:** Confirmed design limitation.

The login and registration tests verify endpoint thresholds, and all backend tests passed.

## 11. Database and Migration Audit

SQLAlchemy models and migration definitions are aligned for the reviewed baseline schema. The initial migration creates missing tables and preserves existing tables/rows.

Migration findings:
- Upgrade/downgrade for the confidence revision passed tests.
- Upgrade/downgrade for the authenticated-probe revision passed static review but there is no focused test shown for that revision alone.
- Initial migration upgrade/downgrade/adoption tests passed.
- Downgrading the initial revision on a fresh database removes the complete AuthShield schema by design.

### Finding DB-001 - Adoption does not reconcile missing columns
- **Finding ID:** DB-001
- **Severity:** MEDIUM
- **Exact file path:** [20261206_0001_initial_schema.py](/C:/Users/viiru/OneDrive/Desktop/AuthShield/backend/migrations/versions/20261206_0001_initial_schema.py)
- **Function/class/component:** `upgrade`
- **Relevant line numbers:** 109-140
- **Description:** The initial revision skips an existing table even if it predates the migration and is missing columns.
- **Technical explanation:** It only checks table names, not table structure, so it does not add missing legacy columns to existing tables.
- **Realistic impact:** A partially upgraded legacy installation could pass migration startup but fail at runtime or startup model checks.
- **Recommended fix:** Compare existing tables/columns and add a reviewed additive compatibility migration for every expected legacy shape.
- **Status:** Suspected risk; not reproduced against a partial legacy schema.

PostgreSQL runtime was not executed in this audit. SQLite migration behavior passed existing tests.

## 12. PDF and JSON Reporting Audit

PDF and JSON reports are generated from database models. Both include severity distribution and finding details.

### Finding RPT-001 - Download UI assumes JSON on failures
- **Finding ID:** RPT-001
- **Severity:** LOW
- **Exact file path:** [App.jsx](/C:/Users/viiru/OneDrive/Desktop/AuthShield/frontend/src/App.jsx)
- **Function/class/component:** `downloadReport`
- **Relevant line numbers:** 124-144
- **Description:** The frontend calls `response.json()` whenever a report download fails.
- **Technical explanation:** A proxy or server returning an HTML/text 500 response is not JSON and can cause a JSON parsing exception instead of the useful API detail.
- **Realistic impact:** Misleading or incomplete user-facing error reporting.
- **Recommended fix:** Parse JSON conditionally or read text for non-JSON failures.
- **Status:** Confirmed code behavior.

No confirmed PDF/JSON secret disclosure was found in tested evidence. PDFs escape text and the JSON report contains only persisted redacted fields.

## 13. Configuration and Deployment Audit

- `.env` is ignored and was not tracked.
- `.env.example` uses placeholders and explicitly warns users to replace secrets.
- Compose requires `POSTGRES_PASSWORD` and `JWT_SECRET` before startup.
- Compose binds host ports to `127.0.0.1`.
- Backend container runs as a non-root user.
- Frontend Docker image uses Nginx and static assets.
- Compose leaves vulnerable labs false.
- No TLS termination or external secret manager is configured.
- CORS rejects wildcard origins with credentials enabled.
- The API has no HSTS because it is intentionally local HTTP.

### Finding DEP-001 - Deployment placeholders can become weak live credentials
- **Finding ID:** DEP-001
- **Severity:** MEDIUM
- **Exact file path:** [.env.example](/C:/Users/viiru/OneDrive/Desktop/AuthShield/.env.example), [docker-compose.yml](/C:/Users/viiru/OneDrive/Desktop/AuthShield/docker-compose.yml)
- **Description:** Compose and example configuration require values but do not prevent copying the documented placeholder JWT/DB password if the operator ignores setup instructions.
- **Technical explanation:** `JWT_SECRET` receives length validation, but a placeholder is long enough to pass; `POSTGRES_PASSWORD` only has presence validation.
- **Realistic impact:** Reuse of publicly known credentials if `.env` placeholders are deployed unchanged.
- **Recommended fix:** Reject obvious placeholders, print startup warnings, and provide deployment-time secret generation plus secret-manager integration.
- **Status:** Confirmed configuration weakness; not confirmed deployed in this environment.

No hardcoded checked-in secret was exposed or confirmed.

## 14. Testing Results

Commands executed:

1. `cd backend && ..\.venv\Scripts\python.exe -m pytest -q`
   - Result: 54 passed, 0 failed, 1 Starlette deprecation warning.
2. `cd frontend && npm test`
   - Result: 2 passed, 0 failed.
3. `cd frontend && npm run build`
   - Result: successful. Vite transformed 449 modules and produced `dist`.
   - One informational chunk-size warning: main JS bundle is 568.37 kB; not a build failure.

Environment-related/not executed:
- Docker Compose runtime was not started because Docker availability and external PostgreSQL runtime were not validated in this inspection.
- No external network targets or production services were scanned.
- No browser interaction automation or visual screenshot audit was executed.
- Frontend test coverage is limited to `endpointSummary`; it does not cover React rendering or end-to-end API flows.

## 15. Confirmed Bugs

1. **BUG-001:** JWT fallback secret changes per process/restart (AUTH-001).
2. **BUG-002:** In Docker/Nginx, per-client limits can aggregate users behind one direct proxy address (RL-001).
3. **BUG-003:** Report-download UI assumes non-2xx responses are JSON (RPT-001).

## 16. Confirmed Security Vulnerabilities

1. **VULN-001:** Conditional intentional BOLA bypass in the enabled vulnerable lab (BOLA-001).
2. **VULN-002:** Conditional intentional SQL concatenation in the enabled vulnerable lab (SQL-001).

No confirmed accidental external SSRF, scanner redirect bypass, authentication bypass, or secure BOLA bypass was found.

## 17. Potential Risks Requiring Further Verification

1. Random JWT fallback behavior across deployed worker processes (AUTH-001).
2. Lack of JWT revocation/refresh controls (AUTH-002).
3. Legacy database adoption missing-column reconciliation (DB-001).
4. Weak/local-service reachability within loopback beyond the intended application (SCAN-001).
5. DNS resolver hangs or slow resolution (SCAN-002).
6. Browser JWT localStorage exposure if a future XSS sink is introduced (frontend).
7. Placeholder credential deployment (DEP-001).

## 18. Missing Features

Explicitly missing or not implemented:
- Refresh-token and revocation system.
- MFA and account recovery.
- Centralized/shared rate-limit store.
- TLS termination and a production certificate/deployment model.
- Centralized secret management.
- Centralized telemetry, monitoring, alerting and retention policy.
- Backup/restore automation and disaster recovery.
- Formal database compatibility reconciliation for partial legacy schemas.
- Comprehensive React component/end-to-end tests.
- Docker runtime and PostgreSQL integration test in the current environment.

Not counted as missing: the README explicitly lists broader scanner limitations such as no `$ref` resolution or full JSON Schema validation.

## 19. Code Quality Improvements

- Add startup-time mandatory secret configuration for non-test environments.
- Extract repeated fetch/error handling in the React app and components.
- Add component tests and API integration tests for login, role-gated navigation and report downloads.
- Centralize rate-limit client identity and add trusted proxy configuration.
- Replace process-local limits with Redis or an equivalent atomic shared store.
- Add legacy-schema column comparisons to migrations.
- Add Docker/PostgreSQL smoke tests and migration upgrade/downgrade automation.
- Add audit-log retention and log integrity considerations.
- Add account security controls: MFA, recovery and revocation.
- Reduce main frontend bundle size by code splitting heavy chart/scanner components.
- Add stronger password policy or breached-password checks.

## 20. Recommended Fix Priority

1. **Immediate**
   - Keep vulnerable labs disabled and never expose them in non-lab deployments.
   - Fail startup for missing/placeholder JWT and database secrets.

2. **High**
   - Add persistent/shared JWT configuration and revocation behavior.
   - Add shared rate-limit state and correct proxy-aware client identity.
   - Ensure Docker/Compose PostgreSQL runtime is tested.

3. **Medium**
   - Reconcile legacy migration schemas by column rather than table name.
   - Improve account password/MFA/recovery controls.
   - Improve report download error handling.
   - Add UI and end-to-end tests.

4. **Low**
   - Add resolver timeout and bundle code splitting.
   - Improve documentation around target isolation and deployment threat boundaries.

## 21. Final Project Completion Assessment

**Backend implementation:** Substantially complete for an educational local application.

**Frontend implementation:** Substantially complete for core workflows; build passes, but component/E2E coverage is limited.

**Scanner safety:** Strong for the documented loopback-only scope. No external-target or unintended redirect behavior was confirmed.

**Security controls:** Good baseline controls, but the project should remain isolated and clearly educational.

**Database/migrations:** Core migrations and adoption behavior pass tests; PostgreSQL and partial legacy-schema compatibility require additional verification.

**Production readiness:** **Not ready**. Production deployment would require TLS, persistent secrets, revocation, shared rate limiting, monitoring, backup/recovery, and a formal threat model.

**Portfolio readiness:** **Ready for local educational use** when vulnerable labs remain disabled and Docker/PostgreSQL runtime is tested in the target environment.

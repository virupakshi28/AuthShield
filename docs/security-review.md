# Release 1.0 security review

## Scope and method

This review covers the current AuthShield source tree and deployment configuration: authentication/JWT handling, password storage, role checks, object ownership, SQL lab isolation, rate limiting, validation and error behavior, CORS/security headers, audit logging, secret configuration, migrations, reports, scanner target restrictions, scanner evidence handling, frontend integration, and Docker Compose.

The review combined source inspection with the project's focused automated security tests and local-only scanner test APIs. It did not probe external systems, run a production deployment, or certify the project for production use.

## Findings

No confirmed exploitable vulnerability was identified by the independent read-only review of the current code. This is a point-in-time result, not a guarantee that the application is free of vulnerabilities.

The current review did not identify exposed credentials or production secrets in the checked-in configuration examples. The `.env` file is ignored; `.env.example` contains placeholders.

## Controls observed

- JWT signatures are restricted to HS256; validation requires subject and expiration claims. The configured signing key must be at least 32 bytes.
- Passwords are bcrypt-hashed, have a bounded input size, and are not written to audit events.
- New accounts receive the least-privileged role. Admin elevation is a local CLI action. Scan history, reports, and assistant requests are checked against scan ownership and role: Users see their own scans, Moderators see scans with an owner, and Admins see all scans, including legacy ownerless scans. Endpoint inventory and aggregate analytics remain privileged.
- Secure lab resource access filters by both resource identifier and owner. Vulnerable BOLA and SQL injection examples are separately disabled by default.
- The vulnerable SQL lab operates on a dedicated in-memory synthetic table and does not query application data.
- The scanner validates and pins loopback targets, restricts ports, disables redirects and environment proxies, skips non-GET operations, bounds operation/request/response counts, and never fetches a spec URL.
- Scanner tokens and response bodies are not persisted; evidence limits headers and redacts authorization. BOLA testing requires operator-provided controlled-account and ownership attestations.
- Optional AI is disabled by default and restricted to a loopback Ollama endpoint. The AI service builds sanitized evidence snapshots, rejects cloud-tagged models, disables proxy/redirect behavior, validates response schemas/references, and provides deterministic report fallback. A real Ollama model was not part of this review's validation.
- Credentialed CORS rejects wildcard origins. API responses use no-store behavior and the app provides browser security headers.
- Docker Compose binds host services to loopback, reads secrets from environment configuration, persists PostgreSQL data, and keeps vulnerable labs disabled.

## Previously addressed issues

Earlier implementation review identified normal-user access to scan analytics/reports, insufficient JWT claim requirements, and legacy scanner transport behavior. Current scan and report routes enforce owner-aware visibility; Admins retain broader access, Moderators see owned scans, and ordinary Users see only their own scans. JWT validation requires `sub` and `exp`; scanner paths validate loopback targets while disabling redirects and proxy environment settings. Regression tests cover the access boundary, token validation, scanner transport constraints, and report access.

## Remaining risks and limitations

- AuthShield is an educational portfolio project and has not undergone a formal penetration test, independent third-party code audit, or production-readiness assessment.
- The scanner deliberately performs only bounded GET checks; it does not resolve OpenAPI `$ref`, fully validate schemas, fuzz inputs, exercise authenticated OAuth flows, or test mutations.
- A finding marked confirmed means the specific behavior was observed in the supplied test conditions. Scanner results require human validation against the API's intended contract.
- Rate limiting is in-process and does not coordinate across workers or replicas.
- JWTs are not revocable before expiry; no refresh-token or account-recovery flow is implemented.
- The vulnerable labs are exploitable by design if enabled. Enabling them on an exposed service is unsafe.
- Compose is a local demonstration configuration without TLS termination, external secrets management, centralized telemetry, or a tested disaster-recovery process.
- PostgreSQL container execution could not be validated in this environment when the Docker engine was unavailable; Compose configuration validation is separate from runtime verification.

## Release status

Treat this as a portfolio-ready educational security tool only after the release checklist is completed in the publishing environment. Do not claim production certification or use it as an authorization decision engine.

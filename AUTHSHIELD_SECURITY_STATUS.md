# AuthShield Security Status

Audit date: 2026-12-14

## Current Status

| Area | Status |
|---|---|
| JWT configuration | Fixed |
| JWT logout/deactivation | Fixed |
| Trusted proxy rate-limit identity | Fixed |
| Shared Redis rate limiting | Implemented |
| Report download errors | Fixed |
| Migration schema validation | Fixed for SQLite and initial/partial schema checks |
| DNS resolution timeout | Fixed |
| Vulnerable BOLA lab | Intentionally vulnerable; disabled unless lab mode is enabled |
| Vulnerable SQL lab | Intentionally vulnerable; disabled unless lab mode is enabled |
| Dependency review | Redis added; placeholder secret checks added |
| Docker Compose syntax | Passed |
| PostgreSQL runtime | Not executed; Docker daemon unavailable |
| Live Redis runtime | Not executed; Docker daemon unavailable |

## Confirmed Improvements

- Persistent JWT secret is mandatory; process-random fallback removed.
- Placeholder JWT and PostgreSQL password values are rejected.
- HS256 remains the only supported signing algorithm.
- JWT issuer, audience, issued-at, JWT ID and token version are validated.
- Logout and account deactivation invalidate existing tokens.
- Secret rotation accepts explicitly configured previous secrets during a bounded deployment transition.
- Only explicitly configured trusted proxy networks may supply the forwarded client address.
- Docker Nginx supplies forwarding headers.
- Redis is an optional atomic shared limiter backend; memory limiting remains documented for local use.
- Report downloads recover from JSON, text, HTML and empty error bodies.
- The initial migration validates existing tables and rejects missing initial columns.
- Session security migration is covered by SQLite tests.
- Vulnerable routes require explicit lab mode plus the individual lab flag.
- Compose keeps vulnerable labs disabled and lab mode disabled.

## Remaining Risks

- No MFA or account recovery.
- No refresh-token rotation.
- PostgreSQL runtime and live Redis runtime were not available.
- Loopback-only scanning protects external destinations but should remain isolated from local host services.
- Application rate limiting in memory is still appropriate only for local/single-process use.
- Production TLS, secret management, monitoring and backups are not included.

## Project Readiness

**Educational/local deployment:** Ready after `.env` is generated and Docker is tested.

**Production deployment:** Not ready without live database/Redis validation and the remaining operational controls listed above.

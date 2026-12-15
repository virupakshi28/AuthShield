# Security testing guide

AuthShield is a controlled local API security lab, not a general-purpose internet scanner. Use only APIs you own or have explicit permission to test.

The application pins JWT signing to HS256, rejects signing secrets shorter than 32 bytes, requires `sub` and `exp` claims, and rejects wildcard CORS origins when credentials are enabled.

## Safety controls

- Scanner requests require an authenticated JWT and an explicit authorization affirmation. Users can access only their own scans; Moderators can access scans with an owner; Admins can access all scans, including legacy ownerless scans. Endpoint inventory and aggregate analytics remain Admin/Moderator-only.
- Targets must be plain HTTP on loopback; approved ports are 80, 8000, 8080, and 5173. Configured hostnames are resolved and pinned to loopback.
- OpenAPI `servers` are ignored. The user-provided spec is never fetched remotely.
- Redirect following and environment proxies are disabled.
- Only GET is invoked. No request bodies, mutations, broad fuzzing, or ID enumeration are performed.
- Each scan is limited to 50 discovered operations, 20 active GET operations, 512 KB of spec input, a configured per-request timeout, and 64 KB of sampled response data.
- Optional rate-limit verification sends at most three GET requests 200 ms apart.
- BOLA checks require two distinct controlled-account tokens and an operator attestation for a resource owned by the first account.
- Tokens and response bodies are not stored. Evidence contains selected headers/status/length only.
- Optional AI reporting and the assistant use a loopback-only Ollama endpoint. AI is disabled by default; no hosted provider is supported, and the model receives a sanitized scan evidence snapshot rather than the original spec, credentials, IDs, or raw response bodies.

## Interpreting findings

Severity represents potential impact; confidence represents the strength of the collected evidence. `confirmed` scanner status means the specific behavior was directly observed under the supplied test conditions, not that every production context has been proven vulnerable. Potential findings identify discrepancies or low-volume signals for manual review. A rate limit not observed in three probes is always potential and low confidence.

Confirm findings against the intended API contract and controlled test data before taking action. Reports do not replace manual security testing.

## Run automated tests

```powershell
Set-Location backend
py -3.14 -m pytest -q
Set-Location ..\frontend
npm run build
```

Scanner integration tests use an in-process ASGI API and do not send requests to external targets. Migration tests use temporary SQLite databases. For dependency audits, install the standalone Python auditor with `py -m pip install pip-audit`, then run `py -m pip_audit -r backend\requirements.txt` and `npm audit`.

## Known gaps

OpenAPI `$ref` resolution, complete JSON Schema validation, request/query/body fuzzing, authenticated OAuth flows, multi-worker shared rate limiting, and generic resource discovery are not implemented. Scanner findings need human validation, and the vulnerable labs are deliberately unsafe when enabled.

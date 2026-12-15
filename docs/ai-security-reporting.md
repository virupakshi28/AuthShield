# Local AI reports and assistant

AuthShield can optionally use a locally installed Ollama model to add explanatory narrative to PDF/JSON assessment reports and answer questions about an accessible scan. AI is disabled by default. AuthShield does not support hosted AI providers or send scan data to external AI services.

The backend exposes a small asynchronous `AIProvider` contract for injection and testing. `LocalOllamaProvider` is the only configured implementation; provider selection cannot enable a hosted service.

## Setup

Install and start Ollama on the same host as a native AuthShield backend process, pull a local model, and configure the backend:

```powershell
ollama pull llama3.2:3b
$env:AI_ENABLED = "true"
$env:AI_MODEL = "llama3.2:3b"
$env:AI_BASE_URL = "http://127.0.0.1:11434"
uvicorn app.main:app --app-dir backend --reload
```

The settings can instead be placed in the backend environment file. See [configuration](configuration.md#optional-local-ai) for all settings and defaults. Restart the backend after changing them.

The provider URL must use plain HTTP on `localhost` or a loopback IP. Requests disable environment proxies and redirects. Cloud-tagged model names are rejected. The current Compose setup's `127.0.0.1` is the backend container itself, so this configuration is for a native backend process; using host Ollama from Compose requires a separately reviewed local networking design.

## Data handling and safety

The model receives a purpose-built scan evidence snapshot, not the database record or original OpenAPI document. The snapshot contains scan status/coverage, operation templates and observed status codes, and finding titles, descriptions, evidence summaries, impact, remediation, and reproduction steps. It omits user/database IDs, authorization notes, JWTs, request/response evidence blobs, and raw response bodies. Target URL credentials and query strings are removed, and common credential-shaped text is redacted before use.

The assistant uses the selected scan and bounded conversation history from the current browser session. Chat history is not persisted by AuthShield and is cleared on sign-out or page reload. Scan visibility is checked on the backend for reports and assistant requests: Users can access their own scans, Moderators can access scans with an owner, and Admins can access all scans, including legacy ownerless scans.

Legacy ownerless scans cannot be assigned a historical user-specific sequence number. They appear only to Admins; their report labels use the legacy scan ID, while the dashboard does not display that ID as a user-facing scan number.

AI output is advisory and grounded against the scan's known evidence references. Structured output is validated; generated finding analyses must correspond to the existing findings, and claimed security strengths must be supported by observed scan evidence. AI does not change stored finding titles, severity, confidence, or evidence. If generation is disabled or fails validation, report downloads use deterministic content; assistant provider failures are shown as errors.

The reports document coverage and limitations, and do not claim that an application is secure. AuthShield does not calculate CVSS because the scan record does not contain a supported scoring method. Human review is required before making security or remediation decisions.

## Report contents

Version 2 JSON reports and PDF reports are generated on demand from saved scan data. They include scan metadata and user-specific number where available, an executive summary, application/scope notes, operation coverage, endpoint analysis, evidence-linked finding details, observed strengths, risk distribution, limitations, and a prioritized remediation roadmap. AI generation status and provider/model metadata are included in the report. The PDF adds a cover, contents, page numbers, headers/footers, and formatted report sections.

The [synthetic version 2 JSON report](example-reports/example-synthetic-scan-v2.json) demonstrates the current format. Every endpoint, account, finding, and evidence detail in that file is invented for documentation and is not a real assessment.

## Current limitations

- Ollama must be reachable on the backend process's loopback interface; host Ollama is not reachable through loopback from the current backend container.
- Report downloads are generated independently. Downloading PDF and JSON may each invoke Ollama.
- No real-world model output is guaranteed; local model quality and latency depend on the selected model and host resources.
- Assistant history is session-only and is not restored after a page reload or sign-out.
- AI output supplements scan evidence and is not a substitute for manual validation or a full penetration test.

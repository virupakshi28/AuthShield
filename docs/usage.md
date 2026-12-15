# Usage guide

## Roles and access

New accounts have the `user` role. Users can create scans and view only their own scan history, findings, and reports. Moderators can view scans with an owner; Admins retain access to all scans, including legacy ownerless scans. Endpoint inventory and aggregate security analytics remain restricted to Admins and Moderators. Promote a local operator account using the CLI described in [installation](installation.md).

## OpenAPI scan

1. Sign in with an account that can access the desired scan (any User can scan their own authorized loopback target).
2. Import or paste an OpenAPI 3.0/3.1 JSON document (up to 512 KB).
3. Enter an authorized loopback URL and scope note, and confirm permission.
4. Optionally add controlled-account tokens for authentication/BOLA checks and select a static GET path for the low-volume rate-limit check.
5. Start the scan and review operation status, finding severity, confidence, evidence, impact, remediation, and reproduction steps.
6. Select a saved scan to download its professional PDF or JSON assessment report. Downloads use the actual scan ID internally; the UI and report headings show the user-specific scan number.

Only GET operations are probed, with at most 20 GET operations per scan. Writes are never sent. See [security testing](security-testing.md) for operational constraints.

## AI reports and assistant

Reports are generated deterministically by default. To enable optional AI narrative and the assistant, follow the local Ollama setup in [configuration](configuration.md#optional-local-ai). AI is off by default and supports only a locally installed Ollama model; AuthShield does not use hosted AI services.

When local AI is enabled, open **AI report assistant**, select an accessible scan, choose **Simple explanation** or **Technical explanation**, and ask a question. The assistant cites scan evidence and states limitations. Conversation history stays in browser memory for the current session; it is cleared when you sign out or reload the page.

AI reports and assistant responses are explanatory, not proof of exploitability or security. If the local model is disabled, unavailable, or produces invalid output, report downloads use deterministic content and the assistant displays an error. See the synthetic [example assessment JSON](example-reports/example-synthetic-scan-v2.json) for the report structure.

## Training labs

The intentionally vulnerable object-access and SQL injection examples are disabled by default. Enable them only on a local training instance:

```powershell
$env:ENABLE_VULNERABLE_LABS = "true"
$env:ENABLE_SQL_INJECTION_LAB = "true"
```

Restart the backend after setting these values. SQL injection demonstrations use only synthetic rows in a separate in-memory database. Never enable the vulnerable labs on a production or network-exposed service.

## Rate-limit dashboard test

The dashboard can send a bounded sequence of requests to the dedicated authenticated probe endpoint. It stops as soon as it observes HTTP 429. Production deployments with multiple workers should replace the process-local counter with a shared atomic store.

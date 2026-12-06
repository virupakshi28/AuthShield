# Usage guide

## Roles and access

New accounts have the `user` role. Users may use enabled training endpoints, but cannot read global scan history, findings, report files, endpoint inventory, or aggregate security analytics. Admins and moderators can access those security-console functions and execute scans. Promote a local operator account using the CLI described in [installation](installation.md).

## OpenAPI scan

1. Sign in with an admin or moderator account.
2. Import or paste an OpenAPI 3.0/3.1 JSON document (up to 512 KB).
3. Enter an authorized loopback URL and scope note, and confirm permission.
4. Optionally add controlled-account tokens for authentication/BOLA checks and select a static GET path for the low-volume rate-limit check.
5. Start the scan and review operation status, finding severity, confidence, evidence, impact, remediation, and reproduction steps.
6. Select a saved scan to download a PDF or JSON report.

Only GET operations are probed, with at most 20 GET operations per scan. Writes are never sent. See [security testing](security-testing.md) for operational constraints.

## Training labs

The intentionally vulnerable object-access and SQL injection examples are disabled by default. Enable them only on a local training instance:

```powershell
$env:ENABLE_VULNERABLE_LABS = "true"
$env:ENABLE_SQL_INJECTION_LAB = "true"
```

Restart the backend after setting these values. SQL injection demonstrations use only synthetic rows in a separate in-memory database. Never enable the vulnerable labs on a production or network-exposed service.

## Rate-limit dashboard test

The dashboard can send a bounded sequence of requests to the dedicated authenticated probe endpoint. It stops as soon as it observes HTTP 429. Production deployments with multiple workers should replace the process-local counter with a shared atomic store.

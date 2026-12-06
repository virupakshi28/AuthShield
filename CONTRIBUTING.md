# Contributing

Thank you for helping improve AuthShield. Contributions should preserve its local-first safety model and existing API behavior.

## Before opening a change

- Keep vulnerable demonstrations isolated and disabled by default.
- Do not add a scanner path that can access non-loopback targets without an explicit, reviewed authorization design.
- Never persist passwords, bearer tokens, cookies, or raw response bodies in audit logs or scan evidence.
- Add focused regression tests for changed behavior and document security-relevant trade-offs.
- Keep database changes additive and provide an Alembic upgrade and downgrade.

## Validation

From the repository root:

```powershell
Set-Location backend
py -3.14 -m pytest -q
Set-Location ..\frontend
npm ci
npm run build
```

If Compose or migrations change, also run `docker compose config --quiet` and verify migration upgrade/downgrade behavior on a disposable database.

## Pull requests

Describe the motivation, security impact, migration implications, and tests run. Do not include real target credentials, personal data, exploit evidence from systems you do not own, or secrets in screenshots and sample reports.

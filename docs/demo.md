# AuthShield controlled BOLA demonstration

This workflow uses only a local AuthShield instance, two synthetic users, and a synthetic resource. It enables the deliberately vulnerable lab only for the demonstration. Do not use real credentials or data, and do not expose this service to a network.

## 1. Start the backend

From the project root, create a virtual environment and install backend dependencies if you have not done so. In a dedicated PowerShell terminal:

```powershell
$env:DATABASE_URL = "sqlite:///./authshield-demo.db"
$env:JWT_SECRET = (py -c "import secrets; print(secrets.token_urlsafe(48))")
$env:CORS_ORIGINS = "http://localhost:5173"
$env:ENABLE_VULNERABLE_LABS = "true"
$env:ENABLE_SQL_INJECTION_LAB = "true"
py -m uvicorn app.main:app --app-dir backend --reload
```

The generated signing key is for this temporary local process only. Keep the terminal open. The lab flags are deliberately enabled only in this isolated demonstration.

## 2. Start the dashboard (optional)

In another terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. You can use the dashboard after promoting the operator account in the next step.

## 3. Register two controlled accounts and create a resource

In a PowerShell terminal at the project root:

```powershell
$api = "http://127.0.0.1:8000"
$runId = [guid]::NewGuid().ToString("N")
$ownerEmail = "owner-$runId@example.com"
$otherEmail = "other-$runId@example.com"
$password = "CorrectHorseBattery9!"

Invoke-RestMethod "$api/api/auth/register" -Method Post -ContentType "application/json" -Body (@{
  email = $ownerEmail
  password = $password
} | ConvertTo-Json)
Invoke-RestMethod "$api/api/auth/register" -Method Post -ContentType "application/json" -Body (@{
  email = $otherEmail
  password = $password
} | ConvertTo-Json)

$setupOwnerLogin = Invoke-RestMethod "$api/api/auth/login" -Method Post -ContentType "application/json" -Body (@{
  email = $ownerEmail
  password = $password
} | ConvertTo-Json)
$setupOwnerToken = $setupOwnerLogin.access_token
$resource = Invoke-RestMethod "$api/api/lab/resources" -Method Post -ContentType "application/json" -Body (@{
  name = "Synthetic owner resource"
  secret_note = "controlled-demo-record"
} | ConvertTo-Json) -Headers @{ Authorization = "Bearer $setupOwnerToken" }
$resourceId = "$($resource.id)"
```

The resource-creation command authenticates the owner inline. For the next commands and scanner authorization, promote that registered owner using the local operator CLI in the same terminal (or another terminal configured with the same database):

```powershell
$env:DATABASE_URL = "sqlite:///./authshield-demo.db"
$env:PYTHONPATH = "backend"
py -m app.cli promote-admin $ownerEmail
```

## 4. Log in and compare the vulnerable and secure routes

```powershell
$ownerLogin = Invoke-RestMethod "$api/api/auth/login" -Method Post -ContentType "application/json" -Body (@{ email = $ownerEmail; password = $password } | ConvertTo-Json)
$otherLogin = Invoke-RestMethod "$api/api/auth/login" -Method Post -ContentType "application/json" -Body (@{ email = $otherEmail; password = $password } | ConvertTo-Json)
$ownerToken = $ownerLogin.access_token
$otherToken = $otherLogin.access_token

curl.exe -sS -H "Authorization: Bearer $otherToken" "$api/api/lab/vulnerable/resources/$resourceId"
curl.exe -sS -o NUL -w "Secure endpoint HTTP %{http_code}`n" -H "Authorization: Bearer $otherToken" "$api/api/lab/secure/resources/$resourceId"
```

Expected: the vulnerable route returns the synthetic resource, including `controlled-demo-record`, to the other account; the secure route returns HTTP `404`. The discrepancy is the controlled BOLA example. The scanner records the access result and bounded response fingerprint; it does not persist the response body or tokens.

## 5. Import the demonstration OpenAPI contract and run the scanner

The checked-in [demo OpenAPI document](demo/openapi.json) describes the two lab GET routes, current-user endpoint, public health endpoint, and a POST operation that the scanner must inventory but skip.

```powershell
$spec = Get-Content -Raw .\docs\demo\openapi.json | ConvertFrom-Json
$bolaCases = @(
  @{
    operation_path = "/api/lab/vulnerable/resources/{resource_id}"
    path_parameters = @{ resource_id = $resourceId }
    owner_token = $ownerToken
    other_token = $otherToken
    resource_owned_by_owner = $true
    accounts_are_distinct = $true
  },
  @{
    operation_path = "/api/lab/secure/resources/{resource_id}"
    path_parameters = @{ resource_id = $resourceId }
    owner_token = $ownerToken
    other_token = $otherToken
    resource_owned_by_owner = $true
    accounts_are_distinct = $true
  }
)
$scanBody = @{
  target_url = $api
  openapi_spec = $spec
  authorization_confirmed = $true
  authorization_note = "Authorized local AuthShield synthetic BOLA demonstration"
  bearer_token = $ownerToken
  alternate_bearer_token = $otherToken
  bola_cases = $bolaCases
}
$adminHeaders = @{ Authorization = "Bearer $ownerToken" }
$scan = Invoke-RestMethod "$api/api/scans/openapi" -Method Post -Headers $adminHeaders -ContentType "application/json" -Body ($scanBody | ConvertTo-Json -Depth 100)
$scan.results | Select-Object title, severity, confidence, status, endpoint | Format-Table
```

Expected: the scan completes; its operation inventory includes the POST as skipped; a confirmed high-severity cross-account finding is recorded for the vulnerable route; the secure route's evidence says the other account was denied. The run is loopback-only and does not send the POST.

## 6. Review findings and audit events

The dashboard at `http://localhost:5173` displays scan history, findings, confidence, remediation, and recent security events for the promoted admin. You can also query the APIs:

```powershell
$history = Invoke-RestMethod "$api/api/scans" -Headers $adminHeaders
$history | Select-Object id, target_url, status, findings_count | Format-Table
$summary = Invoke-RestMethod "$api/api/dashboard/summary" -Headers $adminHeaders
$summary.recent_events | Select-Object event_type, detail, created_at | Format-Table
```

The scan response is also available in `$scan`. Scan history is available at `GET /api/scans`.

## 7. Export the PDF report

```powershell
New-Item -ItemType Directory -Force .\reports | Out-Null
curl.exe -sS -H "Authorization: Bearer $ownerToken" -o ".\reports\authshield-scan-$($scan.id).pdf" "$api/api/scans/$($scan.id)/report.pdf"
Get-Item ".\reports\authshield-scan-$($scan.id).pdf" | Select-Object Name, Length
```

The PDF contains scan metadata, severity distribution, finding evidence, reproduction guidance, impact, and remediation. A JSON export is available at `/api/scans/{id}/report.json`. The `reports/` output directory is ignored by Git.

## 8. Stop and clean up

Stop the backend and Vite with `Ctrl+C`. The vulnerable lab flag is process-local and should not be carried into another deployment. If you want to delete the synthetic database, from the project root run:

```powershell
Remove-Item .\authshield-demo.db
```

Only remove that named disposable demo database after confirming the demo server has stopped. No real credentials or data should be stored in this demonstration.

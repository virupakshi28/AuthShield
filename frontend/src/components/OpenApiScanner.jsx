import { useState } from "react";
import { endpointSummary } from "./openApiScannerUtils.js";
import "./OpenApiScanner.css";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

function formatDetail(detail) {
  if (Array.isArray(detail)) return detail.map((item) => item.msg || "Invalid input").join("; ");
  return detail || "The scan request failed.";
}

export { endpointSummary };

export default function OpenApiScanner({ accessToken, onCompleted, onDownload, downloadingReport }) {
  const [targetUrl, setTargetUrl] = useState("http://127.0.0.1:8000");
  const [specText, setSpecText] = useState("");
  const [bearerToken, setBearerToken] = useState("");
  const [alternateToken, setAlternateToken] = useState("");
  const [authorizationNote, setAuthorizationNote] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [bolaPath, setBolaPath] = useState("");
  const [bolaParameters, setBolaParameters] = useState("{}");
  const [resourceOwned, setResourceOwned] = useState(false);
  const [accountsDistinct, setAccountsDistinct] = useState(false);
  const [rateLimitPath, setRateLimitPath] = useState("");
  const [scan, setScan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function loadSpec(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 512_000) {
      setError("OpenAPI JSON files must be 512 KB or smaller.");
      return;
    }
    try {
      const text = await file.text();
      const document = JSON.parse(text);
      setSpecText(JSON.stringify(document, null, 2));
      setError("");
    } catch {
      setError("The selected file is not valid JSON.");
    }
  }

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setScan(null);
    try {
      const document = JSON.parse(specText);
      const bolaCases = [];
      if (bolaPath.trim()) {
        const pathParameters = JSON.parse(bolaParameters);
        if (!bearerToken || !alternateToken) throw new Error("Provide both controlled-account tokens for a BOLA case.");
        if (!resourceOwned || !accountsDistinct) throw new Error("Confirm the object owner and the two distinct test accounts.");
        bolaCases.push({
          operation_path: bolaPath.trim(),
          path_parameters: pathParameters,
          owner_token: bearerToken,
          other_token: alternateToken,
          resource_owned_by_owner: resourceOwned,
          accounts_are_distinct: accountsDistinct,
        });
      }
      const response = await fetch(`${API}/api/scans/openapi`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          target_url: targetUrl,
          openapi_spec: document,
          authorization_confirmed: authorized,
          authorization_note: authorizationNote,
          bearer_token: bearerToken || null,
          alternate_bearer_token: alternateToken || null,
          bola_cases: bolaCases,
          rate_limit_operation: rateLimitPath.trim() || null,
        }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(formatDetail(data.detail));
      setScan(data);
      onCompleted?.(data);
    } catch (reason) {
      setError(reason instanceof SyntaxError ? "OpenAPI input must be valid JSON." : reason.message);
    } finally {
      setBearerToken("");
      setAlternateToken("");
      setBusy(false);
    }
  }

  return (
    <section className="panel openapi-scanner">
      <div className="panel-head">
  <div>
    <h2>OpenAPI security scan</h2>
    <p>Available to all authenticated users. Imports OpenAPI 3.0/3.1 JSON and probes read-only GET operations on loopback only.</p>
  </div>
  <span className="live">SAFE MODE</span>
</div>

      <form className="scanner-form" onSubmit={submit}>
        <label>Authorized loopback API base URL</label>
        <input value={targetUrl} onChange={(event) => setTargetUrl(event.target.value)} required />

        <label>OpenAPI JSON</label>
        <input type="file" accept=".json,application/json" onChange={loadSpec} />
        <textarea
          value={specText}
          onChange={(event) => setSpecText(event.target.value)}
          placeholder='Paste an OpenAPI 3.0/3.1 JSON document here (maximum 512 KB)'
          rows={9}
          required
        />

        <div className="scanner-columns">
          <div>
            <label>Primary controlled-account bearer token (optional)</label>
            <input type="password" autoComplete="off" value={bearerToken} onChange={(event) => setBearerToken(event.target.value)} />
          </div>
          <div>
            <label>Alternate controlled-account token (optional)</label>
            <input type="password" autoComplete="off" value={alternateToken} onChange={(event) => setAlternateToken(event.target.value)} />
          </div>
        </div>
        <p className="hint">Tokens are sent only in Authorization headers to the local target; they are not saved in scan records or findings.</p>

        <details className="scanner-options">
          <summary>Optional controlled BOLA and rate-limit checks</summary>
          <label>Protected GET path for BOLA (OpenAPI template)</label>
          <input value={bolaPath} onChange={(event) => setBolaPath(event.target.value)} placeholder="/accounts/{account_id}" />
          <label>Path parameter values as JSON</label>
          <textarea value={bolaParameters} onChange={(event) => setBolaParameters(event.target.value)} rows={2} />
          <label className="check-label"><input type="checkbox" checked={resourceOwned} onChange={(event) => setResourceOwned(event.target.checked)} /> The supplied object belongs to the primary account</label>
          <label className="check-label"><input type="checkbox" checked={accountsDistinct} onChange={(event) => setAccountsDistinct(event.target.checked)} /> The tokens represent two distinct controlled accounts</label>
          <label>Static GET path for low-volume rate-limit verification (optional)</label>
          <input value={rateLimitPath} onChange={(event) => setRateLimitPath(event.target.value)} placeholder="/health" />
          <p className="hint">Rate-limit verification sends at most three GET requests, 200 ms apart. It does not generate traffic bursts.</p>
        </details>

        <label>Authorization scope / confirmation note</label>
        <input
          value={authorizationNote}
          onChange={(event) => setAuthorizationNote(event.target.value)}
          minLength={12}
          maxLength={500}
          placeholder="Describe the local API and your permission to test it"
          required
        />
        <label className="check-label authorization-check">
          <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} required />
          I am authenticated as an authorized operator and have permission to test this loopback target.
        </label>
        <button className="primary" type="submit" disabled={busy || !authorized}>
          {busy ? "Scanning..." : "Import spec and scan"}
        </button>
      </form>

      {error && <div className="alert scanner-alert">{error}</div>}
      {scan && (
        <div className="scan-output">
          <div className="scan-result-summary">
            Scan #{scan.scan_number ?? "—"} · {scan.status} · {scan.endpoints.length} operations discovered · {scan.findings_count} findings
          </div>
            <div className="scan-result-actions">
              <button
                className="subtle"
                type="button"
                disabled={Boolean(downloadingReport)}
                onClick={() => onDownload?.(scan, "pdf")}
              >
                {downloadingReport === `${scan.id}:pdf` ? "Downloading PDF..." : "Download PDF Report"}
              </button>
              <button
                className="subtle"
                type="button"
                disabled={Boolean(downloadingReport)}
                onClick={() => onDownload?.(scan, "json")}
              >
                {downloadingReport === `${scan.id}:json` ? "Downloading JSON..." : "Download JSON Report"}
              </button>
            </div>
          <h3>Discovered operations</h3>
          <div className="operation-list">
            {scan.endpoints.map((endpoint) => (
              <div className="operation-row" key={endpoint.id}>
                <code>{endpoint.method}</code>
                <span>{endpoint.path}</span>
                <small>{endpointSummary(endpoint)}</small>
              </div>
            ))}
          </div>
          <h3>Findings and remediation</h3>
          {scan.results.length ? scan.results.map((finding) => (
            <article className="finding-card" key={finding.id}>
              <div className="finding-heading">
                <strong>{finding.title}</strong>
                <span className={`severity severity-${finding.severity}`}>{finding.severity}</span>
                <span className="finding-status">confidence: {finding.confidence}</span>
                <span className="finding-status">{finding.status}</span>
              </div>
              <p>{finding.endpoint}</p>
              <p>{finding.description}</p>
              {finding.details && (
                <details>
                  <summary>Impact, remediation, reproduction and redacted evidence</summary>
                  <p><b>Impact:</b> {finding.details.impact}</p>
                  <p><b>Remediation:</b> {finding.details.remediation}</p>
                  <p><b>Reproduction:</b> {finding.details.reproduction_steps}</p>
                  <pre>{finding.details.request_evidence}{"\n"}{finding.details.response_evidence}</pre>
                </details>
              )}
            </article>
          )) : <p className="empty">No findings were produced by the selected read-only checks.</p>}
        </div>
      )}
    </section>
  );
}

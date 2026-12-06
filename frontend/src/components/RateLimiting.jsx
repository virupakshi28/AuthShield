import { useEffect, useState } from "react";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";
const PROBE_PATH = "/api/rate-limit/probe";
const MAX_PROBE_REQUESTS = 10;

export default function RateLimiting({ accessToken, onTested }) {
  const [configuration, setConfiguration] = useState(null);
  const [results, setResults] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetch(`${API}/api/rate-limit/config`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    })
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load rate-limit settings.");
        setConfiguration(data);
      })
      .catch((reason) => setError(reason.message));
  }, [accessToken]);

  async function runProbe() {
    setBusy(true);
    setError("");
    setResults([]);
    const configuredLimit = configuration?.endpoints?.[`GET ${PROBE_PATH}`]?.limit || 3;
    const requestCount = Math.min(configuredLimit + 1, MAX_PROBE_REQUESTS);
    const observed = [];
    try {
      for (let index = 0; index < requestCount; index += 1) {
        const response = await fetch(`${API}${PROBE_PATH}`, {
          headers: { Authorization: `Bearer ${accessToken}` },
        });
        observed.push(response.status);
        if (response.status === 429) break;
      }
      setResults(observed);
      onTested?.();
    } catch (reason) {
      setError(reason.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" id="rate-limiting">
      <div className="panel-head">
        <div><h2>Rate limiting</h2><p>Configured per-endpoint and global request budgets</p></div>
        <span className="live">HTTP 429</span>
      </div>
      {configuration ? (
        <>
          <div className="rate-rule">
            <strong>Global API limit</strong>
            <span>{configuration.global.limit} requests / {configuration.global.window_seconds}s</span>
          </div>
          {Object.entries(configuration.endpoints).map(([endpoint, rule]) => (
            <div className="rate-rule" key={endpoint}>
              <code>{endpoint}</code>
              <span>{rule.limit} requests / {rule.window_seconds}s</span>
            </div>
          ))}
          <p className="hint">Rate-limit rules are configured with RATE_LIMIT_RULES_JSON. The login endpoint has its own per-client limit; excess requests are recorded as security events.</p>
        </>
      ) : <p className="muted">Loading current rate-limit configuration…</p>}
      <button className="primary" type="button" onClick={runProbe} disabled={busy || !configuration}>
        {busy ? "Testing…" : "Run bounded rate-limit test"}
      </button>
      <p className="hint">The test calls a dedicated authenticated probe endpoint sequentially, stops on the first 429, and sends at most {MAX_PROBE_REQUESTS} requests.</p>
      {results.length > 0 && (
        <div className="probe-results" role="status">
          <strong>{results.includes(429) ? "Rate limit enforced" : "No 429 observed in this bounded test"}</strong>
          <span>HTTP statuses: {results.join(" → ")}</span>
        </div>
      )}
      {error && <div className="alert">{error}</div>}
    </section>
  );
}

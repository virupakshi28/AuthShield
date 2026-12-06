import { useState } from "react";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";
const INJECTION_INPUT = "unknown' OR '1'='1";

export default function SQLInjectionLab({ accessToken }) {
  const [query, setQuery] = useState("Alex Example");
  const [comparison, setComparison] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function compare(value) {
    setBusy(true);
    setError("");
    setComparison(null);
    try {
      const headers = { Authorization: `Bearer ${accessToken}` };
      const queryString = new URLSearchParams({ name: value }).toString();
      const [vulnerableResponse, secureResponse] = await Promise.all([
        fetch(`${API}/api/lab/sql/vulnerable/search?${queryString}`, { headers }),
        fetch(`${API}/api/lab/sql/secure/search?${queryString}`, { headers }),
      ]);
      const [vulnerable, secure] = await Promise.all([
        vulnerableResponse.json(),
        secureResponse.json(),
      ]);
      if (!vulnerableResponse.ok) throw new Error(vulnerable.detail || "Vulnerable lab endpoint is unavailable.");
      if (!secureResponse.ok) throw new Error(secure.detail || "Secure lab endpoint is unavailable.");
      setComparison({ vulnerable, secure });
    } catch (reason) {
      setError(reason.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" id="sql-injection-lab">
      <div className="panel-head">
        <div><h2>SQL injection lab</h2><p>Side-by-side comparison against synthetic records only</p></div>
        <span className="live">ISOLATED LAB</span>
      </div>
      <p className="hint">The vulnerable demonstration is disabled unless ENABLE_SQL_INJECTION_LAB=true. It can only query the dedicated synthetic lab table. Never use real or sensitive data.</p>
      <form className="lab-query" onSubmit={(event) => { event.preventDefault(); compare(query); }}>
        <label htmlFor="sql-lab-query">Synthetic name or controlled test input</label>
        <input id="sql-lab-query" value={query} maxLength={100} onChange={(event) => setQuery(event.target.value)} required />
        <div className="lab-actions">
          <button className="primary" disabled={busy}>{busy ? "Comparing…" : "Compare endpoints"}</button>
          <button className="subtle" type="button" disabled={busy} onClick={() => { setQuery(INJECTION_INPUT); compare(INJECTION_INPUT); }}>
            Run safe demonstration
          </button>
        </div>
      </form>
      {error && <div className="alert">{error}</div>}
      {comparison && (
        <div className="sql-comparison">
          {[comparison.vulnerable, comparison.secure].map((result) => (
            <article className="sql-result" key={result.query_mode}>
              <h3>{result.vulnerable ? "Vulnerable · string concatenation" : "Secure · parameterized query"}</h3>
              <p>{result.records.length} synthetic record(s) returned</p>
              <div className="sql-records">
                {result.records.length ? result.records.map((record) => (
                  <div className="sql-record" key={record.id}>
                    <strong>{record.name}</strong><span>{record.department}</span><small>{record.note}</small>
                  </div>
                )) : <span className="muted">No matching records.</span>}
              </div>
            </article>
          ))}
        </div>
      )}
      <details className="scanner-options">
        <summary>Remediation recommendation</summary>
        <p>Use parameterized queries for every user-controlled value, validate input for business rules, and apply least-privilege database access. Escaping strings manually is not a substitute for bound parameters.</p>
      </details>
    </section>
  );
}

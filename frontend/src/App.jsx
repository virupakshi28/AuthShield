import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import OpenApiScanner, { endpointSummary } from "./components/OpenApiScanner.jsx";
import RateLimiting from "./components/RateLimiting.jsx";
import SQLInjectionLab from "./components/SQLInjectionLab.jsx";
import "./security-pages.css";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

export default function App() {
  const [token, setToken] = useState(localStorage.getItem("authshield-token") || "");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [summary, setSummary] = useState(null);
  const [endpoints, setEndpoints] = useState([]);
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [target, setTarget] = useState("http://localhost:8000/health");
  const [scanSearch, setScanSearch] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("all");
  const [activeNav, setActiveNav] = useState("overview");
  const [error, setError] = useState("");
  const [userRole, setUserRole] = useState("");

  async function request(path, options = {}) {
    const response = await fetch(`${API}${path}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...options.headers,
      },
    });
    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error(`The API returned an unreadable response (HTTP ${response.status}).`);
    }
    if (!response.ok) {
      const failure = new Error(Array.isArray(data.detail) ? data.detail.map((item) => item.msg).join("; ") : data.detail || "Request failed");
      failure.status = response.status;
      throw failure;
    }
    return data;
  }

  async function refreshDashboard() {
    const [stats, history, inventory] = await Promise.all([
      request("/api/dashboard/summary"),
      request("/api/scans"),
      request("/api/endpoints"),
    ]);
    setSummary(stats);
    setScans(history);
    setEndpoints(inventory);
    setSelectedScanId((current) => current || history[0]?.id || null);
  }

  useEffect(() => {
    if (!token) return;
    request("/api/auth/me").then((user) => {
      setUserRole(user.role);
      if (user.role === "admin" || user.role === "moderator") return refreshDashboard();
      setSummary(null);
      setScans([]);
      setEndpoints([]);
      setError("");
    }).catch((reason) => {
      setError(reason.message);
      if (reason.status === 401) {
        setToken("");
        localStorage.removeItem("authshield-token");
      }
    });
  }, [token]);

  async function authenticate(path) {
    try {
      const payload = JSON.stringify({ email, password });
      if (path.endsWith("register")) await request(path, { method: "POST", body: payload });
      const session = path.endsWith("login")
        ? await request(path, { method: "POST", body: payload })
        : await request("/api/auth/login", { method: "POST", body: payload });
      localStorage.setItem("authshield-token", session.access_token);
      setToken(session.access_token);
      setPassword("");
      setError("");
    } catch (reason) {
      setError(reason.message);
    }
  }

  async function startHeaderScan(event) {
    event.preventDefault();
    try {
      await request("/api/scans", { method: "POST", body: JSON.stringify({ target_url: target }) });
      await refreshDashboard();
      setError("");
    } catch (reason) {
      setError(reason.message);
    }
  }

  async function downloadReport(scanId, format = "pdf") {
    try {
      const response = await fetch(`${API}/api/scans/${scanId}/report.${format}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || "Unable to download the PDF report.");
      }
      const report = await response.blob();
      const url = URL.createObjectURL(report);
      const link = document.createElement("a");
      link.href = url;
      link.download = `authshield-scan-${scanId}.${format}`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(reason.message);
    }
  }

  if (!token) {
    return (
      <main className="login">
        <div className="login-card">
          <div className="brand-mark">A</div>
          <p className="eyebrow">API SECURITY OPERATIONS</p>
          <h1>AuthShield</h1>
          <p className="muted">Sign in to your local security console.</p>
          <form onSubmit={(event) => { event.preventDefault(); authenticate("/api/auth/login"); }}>
            <label>Email</label>
            <input type="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
            <label>Password</label>
            <input type="password" required value={password} onChange={(event) => setPassword(event.target.value)} />
            <button className="primary">Sign in</button>
          </form>
          <button className="text-button" onClick={() => authenticate("/api/auth/register")}>Create a local account</button>
          {error && <p className="error">{error}</p>}
        </div>
      </main>
    );
  }

  if (userRole && userRole !== "admin" && userRole !== "moderator") {
    return (
      <main className="content">
        <header>
          <div><p className="eyebrow">AUTHENTICATED WORKSPACE</p><h1>Local security labs</h1></div>
          <button className="subtle" onClick={() => {
            localStorage.removeItem("authshield-token");
            setToken("");
            setUserRole("");
          }}>Sign out</button>
        </header>
        <div className="alert" role="status">Your {userRole} role can use the enabled training labs. Scan history, reports, endpoint inventory, and security analytics require admin or moderator access.</div>
        <RateLimiting accessToken={token} />
        <SQLInjectionLab accessToken={token} />
      </main>
    );
  }

  const chartData = Object.entries(summary?.severity || {}).map(([severity, count]) => ({ severity, count }));
  const selectedScan = scans.find((scan) => scan.id === selectedScanId);
  const visibleFindings = (selectedScan?.results || []).filter((finding) => (
    (findingSeverity === "all" || finding.severity === findingSeverity)
    && `${finding.title} ${finding.category} ${finding.endpoint} ${finding.description}`.toLowerCase().includes(findingSearch.toLowerCase())
  ));
  return (
    <div className="shell">
      <aside>
        <div className="brand"><span className="brand-mark">A</span><strong>AuthShield</strong></div>
        <p className="eyebrow nav-label">WORKSPACE</p>
        {[
          ["overview", "Overview", "◈"],
          ["scans", "Security scans", "⌕"],
          ["vulnerabilities", "Vulnerabilities", "⚑"],
          ["rate-limiting", "Rate Limiting", "↯"],
          ["sql-injection-lab", "SQL Injection Lab", "⌘"],
          ["audit-log", "Security events", "≋"],
        ].map(([id, item, icon]) => (
          <a className={`nav-item ${activeNav === id ? "active" : ""}`} href={`#${id}`} key={id} onClick={() => setActiveNav(id)}>
            <span>{icon}</span>{item}
          </a>
        ))}
        <div className="side-note"><span className="pulse"></span> Local lab mode<small>Only loopback targets allowed</small></div>
      </aside>

      <main className="content">
        <header>
          <div><p className="eyebrow">SECURITY OVERVIEW</p><h1>API security dashboard</h1></div>
          <button className="subtle" onClick={() => {
            localStorage.removeItem("authshield-token");
            setToken("");
            setUserRole("");
            setSummary(null);
          }}>Sign out</button>
        </header>
        {error && <div className="alert">{error}</div>}

        <section className="metrics">
          {[
            ["Endpoints", summary?.endpoints ?? "—"],
            ["Security scans", summary?.scans ?? "—"],
            ["Findings", summary?.findings ?? "—"],
            ["High / Critical", (summary?.severity?.high || 0) + (summary?.severity?.critical || 0)],
          ].map(([label, value]) => (
            <article className="metric" key={label}>
              <span>{label}</span><strong>{value}</strong><small>Live backend data</small>
            </article>
          ))}
        </section>

        <section className="grid" id="overview">
          <article className="panel">
            <div className="panel-head">
              <div><h2>Finding distribution</h2><p>Severity counts from completed scans</p></div>
              <span className="live">LIVE</span>
            </div>
            <div className="chart">
              {summary && (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#25323e" vertical={false} />
                    <XAxis dataKey="severity" stroke="#718091" axisLine={false} tickLine={false} />
                    <YAxis stroke="#718091" axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip contentStyle={{ background: "#121c26", border: "1px solid #25323e", borderRadius: 8 }} />
                    <Bar dataKey="count" fill="#48e0b2" radius={[5, 5, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </article>

          <article className="panel scan-panel">
            <div className="panel-head"><div><h2>Quick header check</h2><p>Read-only check for the configured local API</p></div></div>
            <form onSubmit={startHeaderScan}>
              <label>Loopback URL</label>
              <input value={target} onChange={(event) => setTarget(event.target.value)} />
              <button className="primary">Run header check <span>→</span></button>
            </form>
            <p className="hint">Only configured loopback addresses are accepted. Redirects are not followed.</p>
          </article>
        </section>

        <div id="scans">
        <OpenApiScanner
          accessToken={token}
          onCompleted={(scan) => {
            setSelectedScanId(scan.id);
            refreshDashboard().catch((reason) => setError(reason.message));
          }}
        />
        </div>

        <section className="panel history">
          <div className="panel-head"><div><h2>Endpoint inventory</h2><p>Registered API paths in this application</p></div></div>
          <div className="table">
            {endpoints.map((endpoint) => (
              <div className="table-row" key={endpoint.id}>
                <span>{endpoint.path}</span><span className="status">{endpoint.method}</span><span></span><span>AuthShield API</span>
              </div>
            ))}
          </div>
        </section>

        <section className="panel history" id="scan-history">
          <div className="panel-head"><div><h2>Recent scan history</h2><p>Latest saved scan executions</p></div></div>
          <input
            className="history-search"
            aria-label="Filter scan history"
            placeholder="Filter by target or status"
            value={scanSearch}
            onChange={(event) => setScanSearch(event.target.value)}
          />
          {scans.length ? (
            <div className="table">
              <div className="table-row table-header"><span>Target</span><span>Status</span><span>Findings</span><span>Started</span></div>
              {scans.filter((scan) => `${scan.target_url} ${scan.status}`.toLowerCase().includes(scanSearch.toLowerCase())).map((scan) => (
                <button className="table-row history-button" type="button" key={scan.id} onClick={() => setSelectedScanId(scan.id)}>
                  <span>{scan.target_url}</span><span className="status">{scan.status}</span><span>{scan.findings_count}</span>
                  <span>{new Date(scan.started_at).toLocaleString()}</span>
                </button>
              ))}
            </div>
          ) : <div className="empty">No scans yet.</div>}
          {scans.length > 0 && !scans.some((scan) => `${scan.target_url} ${scan.status}`.toLowerCase().includes(scanSearch.toLowerCase())) && (
            <div className="empty">No scans match this filter.</div>
          )}
        </section>

        {selectedScan && (
          <section className="panel history">
            <div className="panel-head"><div><h2>Selected scan findings</h2><p>Saved evidence and remediation for the selected scan</p></div></div>
            <div className="lab-actions">
              <button className="subtle" type="button" onClick={() => downloadReport(selectedScanId, "pdf")}>Download PDF</button>
              <button className="subtle" type="button" onClick={() => downloadReport(selectedScanId, "json")}>Download JSON</button>
            </div>
            <div className="finding-filters">
              <input
                className="history-search"
                aria-label="Search findings"
                placeholder="Search title, category, endpoint or description"
                value={findingSearch}
                onChange={(event) => setFindingSearch(event.target.value)}
              />
              <select aria-label="Filter findings by severity" value={findingSeverity} onChange={(event) => setFindingSeverity(event.target.value)}>
                {["all", "critical", "high", "medium", "low"].map((severity) => <option key={severity} value={severity}>{severity === "all" ? "All severities" : severity}</option>)}
              </select>
            </div>
            {visibleFindings.length ? visibleFindings.map((finding) => (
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
            )) : <div className="empty">{selectedScan.results.length ? "No findings match these filters." : "No findings in this scan."}</div>}
            <h3>Operation checks</h3>
            {selectedScan.endpoints.map((endpoint) => (
              <div className="operation-row" key={endpoint.id}>
                <code>{endpoint.method}</code><span>{endpoint.path}</span><small>{endpointSummary(endpoint)}</small>
              </div>
            ))}
          </section>
        )}

        <section className="panel history" id="vulnerabilities">
          <div className="panel-head"><div><h2>Vulnerability analytics</h2><p>Finding categories across recent scan history</p></div></div>
          {Object.entries(scans.flatMap((scan) => scan.results).reduce((counts, finding) => {
            counts[finding.category] = (counts[finding.category] || 0) + 1;
            return counts;
          }, {})).map(([category, count]) => (
            <div className="rate-rule" key={category}><strong>{category.replaceAll("_", " ")}</strong><span>{count} finding(s)</span></div>
          ))}
          {!scans.some((scan) => scan.results.length) && <div className="empty">No vulnerability data yet.</div>}
        </section>

        <RateLimiting accessToken={token} onTested={() => refreshDashboard().catch((reason) => setError(reason.message))} />
        <SQLInjectionLab accessToken={token} />

        <section className="panel events" id="audit-log">
          <div className="panel-head"><div><h2>Recent security events</h2><p>Authentication and scan audit events</p></div></div>
          {summary?.recent_events?.length ? summary.recent_events.map((event, index) => (
            <div className="event" key={`${event.event_type}-${index}`}>
              <span className="event-dot"></span><strong>{event.event_type.replaceAll(".", " ")}</strong>
              <span>{event.detail || "—"}</span><time>{new Date(event.created_at).toLocaleString()}</time>
            </div>
          )) : <div className="empty">No recorded events.</div>}
        </section>
      </main>
    </div>
  );
}

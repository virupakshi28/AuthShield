import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import OpenApiScanner from "./components/OpenApiScanner.jsx";
import { endpointSummary, parseDownloadError } from "./components/openApiScannerUtils.js";
import RateLimiting from "./components/RateLimiting.jsx";
import SQLInjectionLab from "./components/SQLInjectionLab.jsx";
import "./security-pages.css";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

export default function App() {
  const [token, setToken] = useState(localStorage.getItem("authshield-token") || "");
  const [profileLoading, setProfileLoading] = useState(Boolean(localStorage.getItem("authshield-token")));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authMode, setAuthMode] = useState("login");
  const [authLoading, setAuthLoading] = useState(false);
  const [success, setSuccess] = useState("");
  const [summary, setSummary] = useState(null);
  const [endpoints, setEndpoints] = useState([]);
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [scanSearch, setScanSearch] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("all");
  const [activeNav, setActiveNav] = useState("overview");
  const [error, setError] = useState("");
  const [userRole, setUserRole] = useState("");
  const [downloadingReport, setDownloadingReport] = useState(null);
  const [assistantScanId, setAssistantScanId] = useState(null);
  const [assistantMessagesByScan, setAssistantMessagesByScan] = useState({});
  const [assistantQuestion, setAssistantQuestion] = useState("");
  const [assistantStyle, setAssistantStyle] = useState("simple");
  const [assistantBusy, setAssistantBusy] = useState(false);
  const [assistantError, setAssistantError] = useState("");

  async function request(path, options = {}) {
    let response;
    try {
      response = await fetch(`${API}${path}`, {
        ...options,
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...options.headers,
        },
      });
    } catch {
      throw new Error(`Unable to reach the AuthShield API at ${API}. Check that the backend is running and CORS_ORIGINS allows this frontend.`);
    }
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

  async function refreshDashboard(isCurrent = () => true, role = userRole) {
    // Every authenticated user can view their own scan history.
    const history = await request("/api/scans");
    if (!isCurrent()) return;

    setScans(history);
    setSelectedScanId((current) => (
      current && history.some((scan) => scan.id === current)
        ? current
        : history[0]?.id || null
    ));

    // Regular users must not request platform-wide analytics or endpoint inventory.
    if (role === "user") {
      setSummary(null);
      setEndpoints([]);
      return;
    }

    // Admins and Moderators can access the summary and endpoint inventory.
    const [stats, inventory] = await Promise.all([
      request("/api/dashboard/summary"),
      request("/api/endpoints"),
    ]);
    if (!isCurrent()) return;

    setSummary(stats);
    setEndpoints(inventory);
  }

  function clearDashboardData() {
    setSummary(null);
    setEndpoints([]);
    setScans([]);
    setSelectedScanId(null);
    setAssistantScanId(null);
    setAssistantMessagesByScan({});
    setAssistantQuestion("");
    setAssistantError("");
  }

  async function signOut(message = "") {
    if (token) {
      try {
        await fetch(`${API}/api/auth/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
        });
      } catch {
        // Local sign-out still clears the browser session if the API is unreachable.
      }
    }
    localStorage.removeItem("authshield-token");
    setToken("");
    setUserRole("");
    setProfileLoading(false);
    setError(message);
    clearDashboardData();
  }

  useEffect(() => {
    if (!token) {
      setUserRole("");
      setProfileLoading(false);
      return;
    }

    let active = true;
    setProfileLoading(true);
    async function loadProfile() {
      try {
        const user = await request("/api/auth/me");
        if (!active) return;
        setUserRole(user.role);
        setError("");
        await refreshDashboard(() => active, user.role);
      } catch (reason) {
        if (!active) return;
        setError(reason.message);
        if (reason.status === 401) {
          signOut();
        } else {
          setUserRole("");
        }
      } finally {
        if (active) setProfileLoading(false);
      }
    }
    loadProfile();
    return () => {
      active = false;
    };
  }, [token]);

  async function authenticate(event) {
    event.preventDefault();
    if (authLoading) return;

    const registering = authMode === "register";
    const path = registering ? "/api/auth/register" : "/api/auth/login";
    setAuthLoading(true);
    setError("");
    setSuccess("");
    try {
      const payload = JSON.stringify({ email, password });
      if (registering) {
        await request(path, { method: "POST", body: payload });
        setPassword("");
        setAuthMode("login");
        setSuccess("Account created successfully. Sign in with your new credentials.");
        return;
      }

      const session = await request(path, { method: "POST", body: payload });
      localStorage.setItem("authshield-token", session.access_token);
      setUserRole("");
      clearDashboardData();
      setProfileLoading(true);
      setToken(session.access_token);
      setPassword("");
    } catch (reason) {
      setError(reason.message);
    } finally {
      setAuthLoading(false);
    }
  }

  async function downloadReport(scan, format = "pdf") {
    const scanId = scan.id;
    const downloadKey = `${scanId}:${format}`;
    setDownloadingReport(downloadKey);
    setError("");
    try {
      const response = await fetch(`${API}/api/scans/${scanId}/report.${format}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) {
        if (response.status === 401) {
          await signOut("Your session expired. Sign in again to download reports.");
          return;
        }
        const message = await parseDownloadError(response, format.toUpperCase());
        throw new Error(message);
      }
      const report = await response.blob();
      const expectedContentType = format === "pdf" ? "application/pdf" : "application/json";
      if (!report.size || !response.headers.get("content-type")?.includes(expectedContentType)) {
        throw new Error(`The server returned an empty or invalid ${format.toUpperCase()} report.`);
      }
      if (format === "pdf") {
        if ((await report.slice(0, 5).text()) !== "%PDF-") {
          throw new Error("The server returned an invalid PDF report.");
        }
      } else {
        try {
          JSON.parse(await report.text());
        } catch {
          throw new Error("The server returned invalid JSON for the report.");
        }
      }
      const url = URL.createObjectURL(report);
      const link = document.createElement("a");
      link.href = url;
      link.download = `AuthShield_Scan_${scan.scan_number ?? "Legacy"}_Report.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(reason.message);
    } finally {
      setDownloadingReport(null);
    }
  }

  async function askAssistant(event) {
    event.preventDefault();
    const scan = scans.find((item) => item.id === assistantScanId);
    const question = assistantQuestion.trim();
    if (!scan || !question || assistantBusy) return;

    const scanId = scan.id;
    const messages = assistantMessagesByScan[scanId] || [];
    setAssistantBusy(true);
    setAssistantError("");
    setAssistantMessagesByScan((current) => ({
      ...current,
      [scanId]: [...(current[scanId] || []), { role: "user", content: question }].slice(-40),
    }));
    try {
      const answer = await request(`/api/scans/${scanId}/assistant`, {
        method: "POST",
        body: JSON.stringify({
          question,
          explanation_style: assistantStyle,
          history: messages.slice(-12).map(({ role, content }) => ({ role, content })),
        }),
      });
      setAssistantMessagesByScan((current) => ({
        ...current,
        [scanId]: [
          ...(current[scanId] || []),
          {
            role: "assistant",
            content: answer.explanation,
            evidence_refs: answer.evidence_refs,
            limitations: answer.limitations,
          },
        ].slice(-40),
      }));
      setAssistantQuestion("");
    } catch (reason) {
      if (reason.status === 401) {
        await signOut("Your session expired. Sign in again to use the report assistant.");
      } else {
        setAssistantError(reason.message);
      }
    } finally {
      setAssistantBusy(false);
    }
  }

  useEffect(() => {
    setAssistantScanId((current) => (
      current && scans.some((scan) => scan.id === current)
        ? current
        : scans[0]?.id || null
    ));
  }, [scans]);

  if (!token) {
    return (
      <main className="login">
        <div className="login-card">
          <div className="brand-mark">A</div>
          <p className="eyebrow">API SECURITY OPERATIONS</p>
          <h1>AuthShield</h1>
          <p className="muted">{authMode === "register" ? "Create a local account to get started." : "Sign in to your local security console."}</p>
          <form onSubmit={authenticate} aria-busy={authLoading}>
            <label htmlFor="auth-email">Email</label>
            <input
              id="auth-email"
              type="email"
              autoComplete="email"
              required
              value={email}
              disabled={authLoading}
              onChange={(event) => { setEmail(event.target.value); setError(""); }}
            />
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              autoComplete={authMode === "register" ? "new-password" : "current-password"}
              required
              minLength={authMode === "register" ? 12 : undefined}
              maxLength={128}
              value={password}
              disabled={authLoading}
              onChange={(event) => { setPassword(event.target.value); setError(""); }}
            />
            {authMode === "register" && <p className="hint">Use at least 12 characters. Passwords are never stored in plain text.</p>}
            <button className="primary" type="submit" disabled={authLoading}>
              {authLoading ? (authMode === "register" ? "Creating account..." : "Signing in...") : (authMode === "register" ? "Create account" : "Sign in")}
            </button>
          </form>
          <button
            className="text-button"
            type="button"
            disabled={authLoading}
            onClick={() => {
              setAuthMode(authMode === "register" ? "login" : "register");
              setError("");
              setSuccess("");
            }}
          >
            {authMode === "register" ? "Already have an account? Sign in" : "Create a local account"}
          </button>
          {success && <p className="success" role="status">{success}</p>}
          {error && <p className="error" role="alert">{error}</p>}
        </div>
      </main>
    );
  }

  if (profileLoading || !userRole) {
    return (
      <main className="content">
        <header>
          <div><p className="eyebrow">AUTHENTICATED WORKSPACE</p><h1>Verifying session</h1></div>
          <button className="subtle" type="button" onClick={signOut}>Sign out</button>
        </header>
        {profileLoading ? <p className="muted">Loading your account and permissions…</p> : <div className="alert" role="alert">{error || "Unable to verify your account."}</div>}
      </main>
    );
  }



  const isAdmin = userRole === "admin";
  const isModerator = userRole === "moderator";
  const canViewPlatformData = isAdmin || isModerator;
  const chartData = Object.entries(summary?.severity || {}).map(([severity, count]) => ({ severity, count }));
  const ownFindingCount = scans.reduce((total, scan) => total + (scan.findings_count || scan.results?.length || 0), 0);
  const ownSeverityCounts = scans.flatMap((scan) => scan.results || []).reduce((counts, finding) => {
    counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    return counts;
  }, {});
  const selectedScan = scans.find((scan) => scan.id === selectedScanId);
  const assistantScan = scans.find((scan) => scan.id === assistantScanId);
  const assistantMessages = assistantScan
    ? assistantMessagesByScan[assistantScan.id] || []
    : [];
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
          ["ai-assistant", "AI report assistant", "✦"],
          ["vulnerabilities", "Vulnerabilities", "⚑"],
          ["rate-limiting", "Rate Limiting", "↯"],
          ["sql-injection-lab", "SQL Injection Lab", "⌘"],
          ...(isAdmin ? [["audit-log", "Security events", "≋"]] : []),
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
          <button className="subtle" type="button" onClick={signOut}>Sign out</button>
        </header>
        {error && <div className="alert">{error}</div>}
        {userRole === "user" && (
          <p className="hint">You are viewing your own scans and findings. Platform-wide analytics and endpoint inventory are restricted to privileged roles.</p>
        )}

        <section className="metrics" id="overview">
          {(canViewPlatformData ? [
            ["Endpoints", summary?.endpoints ?? "—"],
            ["Security scans", summary?.scans ?? "—"],
            ["Findings", summary?.findings ?? "—"],
            ["High / Critical", (summary?.severity?.high || 0) + (summary?.severity?.critical || 0)],
          ] : [
            ["Your scans", scans.length],
            ["Your findings", ownFindingCount],
            ["High / Critical", (ownSeverityCounts.high || 0) + (ownSeverityCounts.critical || 0)],
          ]).map(([label, value]) => (
            <article className="metric" key={label}>
              <span>{label}</span><strong>{value}</strong><small>{canViewPlatformData ? "Platform data" : "Your account data"}</small>
            </article>
          ))}
        </section>

        {canViewPlatformData && (
          <section className="grid" id="overview">
            <article className="panel">
              <div className="panel-head">
                <div><h2>Finding distribution</h2><p>Severity counts from scans visible to your role</p></div>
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
          </section>
        )}

        <div id="scans">
        <OpenApiScanner
          accessToken={token}
          onDownload={downloadReport}
          downloadingReport={downloadingReport}
          onCompleted={(scan) => {
            setSelectedScanId(scan.id);
            setAssistantScanId(scan.id);
            refreshDashboard(() => true, userRole).catch((reason) => setError(reason.message));
          }}
        />
        </div>

        {canViewPlatformData && (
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
        )}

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
                  <span>Scan #{scan.scan_number ?? "—"} · {scan.target_url}</span><span className="status">{scan.status}</span><span>{scan.findings_count}</span>
                  <span>{new Date(scan.started_at).toLocaleString()}</span>
                </button>
              ))}
            </div>
          ) : <div className="empty">No scans yet.</div>}
          {scans.length > 0 && !scans.some((scan) => `${scan.target_url} ${scan.status}`.toLowerCase().includes(scanSearch.toLowerCase())) && (
            <div className="empty">No scans match this filter.</div>
          )}
        </section>

        <section className="panel history ai-assistant" id="ai-assistant">
          <div className="panel-head">
            <div>
              <h2>AI Security Report Assistant</h2>
              <p>Ask evidence-based questions about a scan you are authorized to view.</p>
            </div>
            <span className="live">LOCAL OLLAMA</span>
          </div>
          <p className="hint">AI is disabled until configured. When enabled, scan context is sent only to the loopback Ollama service on the AuthShield backend host. Conversations stay in this browser session.</p>
          {scans.length ? (
            <>
              <div className="assistant-scan-meta">
                <label htmlFor="assistant-scan">Selected scan</label>
                <select
                  id="assistant-scan"
                  value={assistantScanId || ""}
                  onChange={(event) => {
                    setAssistantScanId(Number(event.target.value));
                    setAssistantError("");
                  }}
                >
                  {scans.map((scan) => (
                    <option key={scan.id} value={scan.id}>
                      {`Scan #${scan.scan_number ?? "—"} · ${scan.target_url}`}
                    </option>
                  ))}
                </select>
                {assistantScan && (
                  <p className="muted">
                    Status: {assistantScan.status} · {assistantScan.endpoints.length} operations · {assistantScan.findings_count} findings
                  </p>
                )}
              </div>
              <div className="assistant-chat" aria-live="polite">
                {assistantMessages.length ? assistantMessages.map((message, index) => (
                  <article className={`assistant-message assistant-${message.role}`} key={`${assistantScanId}-${index}`}>
                    <strong>{message.role === "assistant" ? "AuthShield assistant" : "You"}</strong>
                    <p>{message.content}</p>
                    {message.evidence_refs?.length > 0 && (
                      <small>Evidence: {message.evidence_refs.join(", ")}</small>
                    )}
                    {message.limitations?.map((limitation, limitationIndex) => (
                      <small key={`${index}-${limitationIndex}`}>Limitation: {limitation}</small>
                    ))}
                  </article>
                )) : <p className="empty">Ask about findings, observed responses, or scan coverage.</p>}
                {assistantBusy && <p className="muted" role="status">Analyzing the selected scan evidence…</p>}
              </div>
              <form className="assistant-form" onSubmit={askAssistant} aria-busy={assistantBusy}>
                <label htmlFor="assistant-style">Explanation style</label>
                <select
                  id="assistant-style"
                  value={assistantStyle}
                  onChange={(event) => setAssistantStyle(event.target.value)}
                  disabled={assistantBusy}
                >
                  <option value="simple">Simple explanation</option>
                  <option value="technical">Technical explanation</option>
                </select>
                <label htmlFor="assistant-question">Your question</label>
                <textarea
                  id="assistant-question"
                  value={assistantQuestion}
                  onChange={(event) => setAssistantQuestion(event.target.value)}
                  placeholder="For example: What does the HTTP 401 response tell me?"
                  maxLength={2000}
                  rows={3}
                  disabled={assistantBusy}
                  required
                />
                <div className="lab-actions">
                  <button className="primary" type="submit" disabled={assistantBusy || !assistantQuestion.trim()}>
                    {assistantBusy ? "Thinking…" : "Send question"}
                  </button>
                  <button
                    className="subtle"
                    type="button"
                    disabled={assistantBusy || assistantMessages.length === 0}
                    onClick={() => {
                      setAssistantMessagesByScan((current) => ({ ...current, [assistantScanId]: [] }));
                      setAssistantError("");
                    }}
                  >
                    Clear conversation
                  </button>
                </div>
              </form>
              {assistantError && <div className="alert" role="alert">{assistantError}</div>}
            </>
          ) : <div className="empty">Run a scan or select an existing scan to start a conversation.</div>}
        </section>

        {selectedScan && (
          <section className="panel history">
            <div className="panel-head"><div><h2>Scan #{selectedScan.scan_number ?? "—"} findings</h2><p>Status: {selectedScan.status} · {selectedScan.endpoints.length} operations · {selectedScan.findings_count} findings</p></div></div>
            <div className="lab-actions">
              <button className="subtle" type="button" disabled={Boolean(downloadingReport)} onClick={() => downloadReport(selectedScan, "pdf")}>
                {downloadingReport === `${selectedScan.id}:pdf` ? "Downloading PDF..." : "Download PDF Report"}
              </button>
              <button className="subtle" type="button" disabled={Boolean(downloadingReport)} onClick={() => downloadReport(selectedScan, "json")}>
                {downloadingReport === `${selectedScan.id}:json` ? "Downloading JSON..." : "Download JSON Report"}
              </button>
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
          <div className="panel-head"><div><h2>{canViewPlatformData ? "Vulnerability analytics" : "Your vulnerability summary"}</h2><p>{canViewPlatformData ? "Finding categories across scans visible to your role" : "Finding categories from your own scan history"}</p></div></div>
          {Object.entries(scans.flatMap((scan) => scan.results).reduce((counts, finding) => {
            counts[finding.category] = (counts[finding.category] || 0) + 1;
            return counts;
          }, {})).map(([category, count]) => (
            <div className="rate-rule" key={category}><strong>{category.replaceAll("_", " ")}</strong><span>{count} finding(s)</span></div>
          ))}
          {!scans.some((scan) => scan.results.length) && <div className="empty">No vulnerability data yet.</div>}
        </section>

        <RateLimiting accessToken={token} onTested={() => refreshDashboard(() => true, userRole).catch((reason) => setError(reason.message))} />
        <SQLInjectionLab accessToken={token} />

        {isAdmin && (
          <section className="panel events" id="audit-log">
            <div className="panel-head"><div><h2>Recent security events</h2><p>Authentication and scan audit events</p></div></div>
            {summary?.recent_events?.length ? summary.recent_events.map((event, index) => (
              <div className="event" key={`${event.event_type}-${index}`}>
                <span className="event-dot"></span><strong>{event.event_type.replaceAll(".", " ")}</strong>
                <span>{event.detail || "—"}</span><time>{new Date(event.created_at).toLocaleString()}</time>
              </div>
            )) : <div className="empty">No recorded events.</div>}
          </section>
        )}
      </main>
    </div>
  );
}

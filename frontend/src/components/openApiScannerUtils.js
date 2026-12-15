export async function parseDownloadError(response, format = "PDF") {
  const fallback = `Unable to download the ${format} report.`;
  const contentType = response.headers?.get?.("content-type") || "";

  if (contentType.includes("application/json")) {
    try {
      const data = await response.json();
      if (typeof data?.detail === "string" && data.detail.trim()) return data.detail;
      if (Array.isArray(data?.detail)) {
        const message = data.detail
          .map((item) => item.msg || item.message)
          .filter(Boolean)
          .join("; ");
        if (message) return message;
      }
    } catch {
      return fallback;
    }
  }

  try {
    const text = (await response.text()).trim();
    if (text) {
      if (text.startsWith("<")) return `The server returned an unexpected HTML error (HTTP ${response.status}).`;
      return text.slice(0, 500);
    }
  } catch {
    return fallback;
  }

  return fallback;
}

export function endpointSummary(endpoint) {
  const statuses = [
    endpoint.anonymous_status != null
      ? `Anonymous: HTTP ${endpoint.anonymous_status}`
      : null,
  ];

  if (endpoint.authenticated_status != null) {
    statuses.push(`Primary auth: HTTP ${endpoint.authenticated_status}`);
  } else if (endpoint.authenticated_probe_status === "not_provided") {
    statuses.push("Primary auth: token not provided");
  } else if (endpoint.authenticated_probe_status === "failed") {
    statuses.push("Primary auth: request failed");
  } else if (endpoint.authenticated_probe_status === "not_attempted") {
    statuses.push("Primary auth: not attempted");
  }

  if (endpoint.probe_error) statuses.push(endpoint.probe_error);
  if (endpoint.alternate_status != null) {
    statuses.push(`Alternate auth: HTTP ${endpoint.alternate_status}`);
  }

  try {
    const bola = JSON.parse(endpoint.bola_evidence || "[]");
    for (const result of bola) statuses.push(`BOLA ${result.result}`);
  } catch {
    statuses.push("BOLA evidence unavailable");
  }

  try {
    const rateLimit = JSON.parse(endpoint.rate_limit_evidence || "{}");
    if (rateLimit.statuses) statuses.push(`rate ${rateLimit.statuses.join("/")}`);
  } catch {
    statuses.push("rate evidence unavailable");
  }

  return [endpoint.probe_status, ...statuses].filter(Boolean).join(" · ");
}

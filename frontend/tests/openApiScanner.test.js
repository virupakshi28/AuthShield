import assert from "node:assert/strict";
import test from "node:test";

import { endpointSummary, parseDownloadError } from "../src/components/openApiScannerUtils.js";

test("formats report download errors for JSON, text, HTML and empty responses", async () => {
  const jsonResponse = new Response(JSON.stringify({ detail: "Scan not found" }), {
    status: 404,
    headers: { "content-type": "application/json" },
  });
  assert.equal(await parseDownloadError(jsonResponse, "PDF"), "Scan not found");

  const textResponse = new Response("Gateway unavailable", { status: 502 });
  assert.equal(await parseDownloadError(textResponse, "JSON"), "Gateway unavailable");

  const htmlResponse = new Response("<html><body>Bad gateway</body></html>", {
    status: 502,
    headers: { "content-type": "text/html" },
  });
  assert.match(await parseDownloadError(htmlResponse, "PDF"), /unexpected HTML error/);

  const emptyResponse = new Response("", { status: 500 });
  assert.equal(await parseDownloadError(emptyResponse, "PDF"), "Unable to download the PDF report.");
});

test("shows anonymous and primary authentication responses separately", () => {
  const summary = endpointSummary({
    probe_status: "tested",
    anonymous_status: 401,
    authenticated_status: 200,
    authenticated_probe_status: "completed",
    bola_evidence: "[]",
    rate_limit_evidence: "",
  });

  assert.match(summary, /Anonymous: HTTP 401/);
  assert.match(summary, /Primary auth: HTTP 200/);
});

test("does not present a missing or failed authenticated probe as a success", () => {
  const missing = endpointSummary({
    probe_status: "tested",
    anonymous_status: 401,
    authenticated_status: null,
    authenticated_probe_status: "not_provided",
    bola_evidence: "[]",
    rate_limit_evidence: "",
  });
  const failed = endpointSummary({
    probe_status: "tested",
    anonymous_status: 401,
    authenticated_status: null,
    authenticated_probe_status: "failed",
    probe_error: "Authenticated probe: Request timed out.",
    bola_evidence: "[]",
    rate_limit_evidence: "",
  });

  assert.match(missing, /Primary auth: token not provided/);
  assert.match(failed, /Primary auth: request failed/);
  assert.match(failed, /Request timed out/);
  assert.doesNotMatch(failed, /Primary auth: HTTP/);
});

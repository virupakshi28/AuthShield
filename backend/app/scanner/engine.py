
import asyncio
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from app.scanner.openapi import Operation

MAX_RESPONSE_BYTES = 64 * 1024
MAX_GET_OPERATIONS = 20
RATE_LIMIT_PROBES = 3


@dataclass
class ResponseSnapshot:
    status_code: int
    headers: dict[str, str]
    body_sample: bytes
    body_truncated: bool

    @property
    def body_hash(self) -> str:
        return hashlib.sha256(self.body_sample).hexdigest()


@dataclass
class EngineResult:
    endpoints: list[dict[str, Any]]
    findings: list[dict[str, Any]]


def create_client(timeout: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    )


def _headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "Accept-Encoding": "identity",
    }
    if token:
        headers["Authorization"] = (
            token
            if token.lower().startswith("bearer ")
            else f"Bearer {token}"
        )
    return headers


async def _snapshot(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    token: str | None = None,
) -> ResponseSnapshot:
    body = bytearray()
    truncated = False

    async with client.stream(
        method,
        url,
        headers=_headers(token),
        follow_redirects=False,
    ) as response:
        async for chunk in response.aiter_raw():
            remaining = MAX_RESPONSE_BYTES - len(body)

            if len(chunk) > remaining:
                body.extend(chunk[:remaining])
                truncated = True
                break

            body.extend(chunk)

        return ResponseSnapshot(
            status_code=response.status_code,
            headers={
                key.lower(): value
                for key, value in response.headers.items()
            },
            body_sample=bytes(body),
            body_truncated=truncated,
        )


def _redacted_headers(headers: dict[str, str]) -> dict[str, str]:
    relevant = {
        "content-type",
        "content-length",
        "cache-control",
        "retry-after",
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
    }

    safe_headers: dict[str, str] = {}

    for key, value in headers.items():
        normalized = key.lower()

        if normalized not in relevant:
            continue

        value = value[:300]

        if normalized == "content-security-policy":
            value = re.sub(
                r"(?i)(nonce-)[A-Za-z0-9+/_=-]+",
                r"\1[REDACTED]",
                value,
            )

        safe_headers[key] = value

    return safe_headers


def _evidence(
    operation: Operation,
    snapshot: ResponseSnapshot,
    base_url: str,
    note: str = "",
) -> tuple[str, str]:

    request_evidence = {
        "method": operation.method,
        "target": f"{base_url}{operation.path}",
        "headers": {"Authorization": "[REDACTED]"},
        "note": note,
    }

    response_evidence = {
        "status": snapshot.status_code,
        "headers": _redacted_headers(snapshot.headers),
        "body_sample_bytes": len(snapshot.body_sample),
        "body_sample_truncated": snapshot.body_truncated,
        "body_saved": False,
    }

    return (
        json.dumps(request_evidence),
        json.dumps(response_evidence),
    )


def _finding(
    *,
    operation: Operation,
    base_url: str,
    snapshot: ResponseSnapshot,
    title: str,
    category: str,
    severity: str,
    confidence: str | None = None,
    status: str,
    description: str,
    impact: str,
    remediation: str,
    reproduction_steps: str,
    note: str = "",
) -> dict[str, Any]:

    request_evidence, response_evidence = _evidence(
        operation,
        snapshot,
        base_url,
        note,
    )

    return {
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": confidence or (
            "high" if status == "confirmed" else "medium"
        ),
        "endpoint": f"{operation.method} {operation.path}",
        "description": description,
        "evidence": response_evidence,
        "status": status,
        "details": {
            "impact": impact,
            "remediation": remediation,
            "reproduction_steps": reproduction_steps,
            "request_evidence": request_evidence,
            "response_evidence": response_evidence,
        },
    }


def _response_matches_spec(
    operation: Operation,
    snapshot: ResponseSnapshot,
) -> bool:

    if (
        not operation.expected_responses
        or "DEFAULT" in operation.expected_responses
    ):
        return True

    code = str(snapshot.status_code)

    return (
        code in operation.expected_responses
        or f"{code[0]}XX" in operation.expected_responses
    )


def _expects_json(
    operation: Operation,
    status_code: int,
) -> bool:

    responses: dict[str, Any] = getattr(
        operation,
        "response_content",
        {},
    )

    response = (
        responses.get(str(status_code))
        or responses.get(f"{str(status_code)[0]}XX")
        or responses.get("DEFAULT")
    )

    return (
        isinstance(response, dict)
        and any(
            "json" in content_type.lower()
            for content_type in response
        )
    )


def _record_bola_evidence(
    endpoint: dict[str, Any],
    evidence: dict[str, Any],
) -> None:

    records = json.loads(endpoint["bola_evidence"])
    records.append(evidence)
    endpoint["bola_evidence"] = json.dumps(records)


def _record_probe_error(
    endpoint: dict[str, Any],
    phase: str,
    error: str | None,
) -> None:
    if error:
        message = f"{phase}: {error}."
        endpoint["probe_error"] = " ".join(
            part for part in (endpoint["probe_error"], message) if part
        )


async def _try_snapshot(
    client: httpx.AsyncClient,
    operation: Operation,
    base_url: str,
    path: str,
    token: str | None,
) -> tuple[ResponseSnapshot | None, str | None]:

    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"

    try:
        snapshot = await _snapshot(client, operation.method, url, token)
        return snapshot, None
    except httpx.TimeoutException:
        return None, "Request timed out"
    except httpx.ConnectError:
        return None, "Connection failed"
    except httpx.HTTPError:
        return None, "HTTP transport error"


async def run_openapi_scan(
    *,
    base_url: str,
    operations: list[Operation],
    timeout: float,
    bearer_token: str | None,
    alternate_bearer_token: str | None,
    bola_cases: list[dict[str, Any]],
    rate_limit_operation: str | None,
    client: httpx.AsyncClient | None = None,
) -> EngineResult:

    owns_client = client is None
    active_client = client or create_client(timeout)

    endpoints: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    tested_gets = 0

    try:
        if owns_client:
            await active_client.__aenter__()

        for operation in operations:

            row: dict[str, Any] = {
                "method": operation.method,
                "path": operation.path,
                "operation_id": operation.operation_id,
                "probe_status": "skipped_method",
                "anonymous_status": None,
                "authenticated_status": None,
                "authenticated_probe_status": (
                    "not_attempted" if bearer_token else "not_provided"
                ),
                "probe_error": None,
                "alternate_status": None,
                "rate_limit_evidence": "",
                "bola_evidence": "[]",
            }

            endpoints.append(row)

            if operation.method != "GET":
                continue

            if tested_gets >= MAX_GET_OPERATIONS:
                row["probe_status"] = "skipped_probe_budget"
                continue

            tested_gets += 1

            concrete_path = operation.concrete_path()

            if concrete_path is None:
                row["probe_status"] = "skipped_missing_path_example"
                continue

            anonymous, anonymous_error = await _try_snapshot(
                active_client,
                operation,
                base_url,
                concrete_path,
                None,
            )

            if anonymous is None:
                row["probe_status"] = "unreachable"
                _record_probe_error(row, "Anonymous probe", anonymous_error)
                continue

            row["anonymous_status"] = anonymous.status_code

            authenticated = None

            if bearer_token:
                authenticated, authenticated_error = await _try_snapshot(
                    active_client,
                    operation,
                    base_url,
                    concrete_path,
                    bearer_token,
                )

                if authenticated:
                    row["authenticated_status"] = authenticated.status_code
                    row["authenticated_probe_status"] = "completed"
                else:
                    row["authenticated_probe_status"] = "failed"
                    _record_probe_error(
                        row, "Authenticated probe", authenticated_error
                    )

            if alternate_bearer_token and operation.security_required:
                alternate, alternate_error = await _try_snapshot(
                    active_client,
                    operation,
                    base_url,
                    concrete_path,
                    alternate_bearer_token,
                )

                if alternate:
                    row["alternate_status"] = alternate.status_code
                else:
                    _record_probe_error(
                        row, "Alternate authentication probe", alternate_error
                    )

            row["probe_status"] = "tested"

            selected = (
                authenticated
                if authenticated
                and 200 <= authenticated.status_code < 400
                else anonymous
            )

            if (
                operation.security_required
                and 200 <= anonymous.status_code < 300
            ):
                findings.append(_finding(
                    operation=operation,
                    base_url=base_url,
                    snapshot=anonymous,
                    title="OpenAPI-protected operation accepted an unauthenticated request",
                    category="authentication",
                    severity="high",
                    status="potential",
                    description="The OpenAPI operation declares security requirements, but the unauthenticated GET returned a success status. This may indicate missing enforcement or a specification mismatch.",
                    impact="An unauthenticated caller may access data or functionality documented as protected.",
                    remediation="Enforce the declared authentication scheme in the service and keep the OpenAPI security declaration aligned with runtime behavior.",
                    reproduction_steps="Send the operation's GET request without an Authorization header and compare the result with its OpenAPI security declaration.",
                    note="Unauthenticated probe; response body not persisted",
                ))

            if selected.status_code >= 500:
                findings.append(_finding(
                    operation=operation,
                    base_url=base_url,
                    snapshot=selected,
                    title="Server error from documented GET operation",
                    category="error_handling",
                    severity="medium",
                    status="potential",
                    description=f"The operation returned HTTP {selected.status_code} during a read-only request.",
                    impact="Unhandled errors can disclose implementation details or make the API unreliable.",
                    remediation="Handle expected and invalid inputs explicitly, return a generic error response, and keep diagnostic details in protected server logs.",
                    reproduction_steps=f"Repeat the documented GET request for {operation.path} using the same authorized local test setup.",
                ))

            elif not _response_matches_spec(operation, selected):
                findings.append(_finding(
                    operation=operation,
                    base_url=base_url,
                    snapshot=selected,
                    title="Response status is not declared by OpenAPI",
                    category="response_validation",
                    severity="low",
                    status="potential",
                    description=f"HTTP {selected.status_code} was not listed in this operation's documented responses.",
                    impact="Undocumented response behavior complicates client error handling and may expose inconsistent API behavior.",
                    remediation="Document the response status or adjust the implementation to return a documented status.",
                    reproduction_steps=f"Call the read-only GET operation {operation.path} and compare its status with the OpenAPI responses.",
                ))

            if _expects_json(operation, selected.status_code):
                content_type = selected.headers.get(
                    "content-type",
                    "",
                ).lower()

                try:
                    json.loads(selected.body_sample)
                    valid_json = not selected.body_truncated
                except (json.JSONDecodeError, UnicodeDecodeError):
                    valid_json = False

                if "json" not in content_type or not valid_json:
                    findings.append(_finding(
                        operation=operation,
                        base_url=base_url,
                        snapshot=selected,
                        title="Response does not match the documented JSON representation",
                        category="response_validation",
                        severity="medium",
                        status="potential",
                        description="The documented response declares JSON, but the observed content type or bounded response sample did not validate as complete JSON.",
                        impact="Clients may fail to safely parse the response or may handle malformed data inconsistently.",
                        remediation="Return the documented JSON media type and a schema-conforming JSON body; add response-model validation.",
                        reproduction_steps=f"Call {operation.path} and compare the response media type and JSON body with the OpenAPI response declaration.",
                    ))

            for header, title, severity, remediation in (
                ("x-content-type-options", "Missing X-Content-Type-Options header", "low", "Set X-Content-Type-Options: nosniff on API responses."),
                ("x-frame-options", "Missing X-Frame-Options header", "low", "Set X-Frame-Options: DENY or SAMEORIGIN where framing is required."),
                ("content-security-policy", "Missing Content-Security-Policy header", "medium", "Define a restrictive Content-Security-Policy appropriate to the API and its documentation."),
            ):

                if header not in selected.headers:
                    findings.append(_finding(
                        operation=operation,
                        base_url=base_url,
                        snapshot=selected,
                        title=title,
                        category="security_headers",
                        severity=severity,
                        status="confirmed",
                        description=f"The observed response omitted the {header} security header.",
                        impact="Missing browser security headers can increase exposure to content-type sniffing, framing, or content-injection risks in browser contexts.",
                        remediation=remediation,
                        reproduction_steps=f"Inspect response headers from the local GET operation {operation.path}.",
                    ))

        by_path = {
            (operation.method, operation.path): operation
            for operation in operations
        }

        for case in bola_cases:

            operation = by_path.get(
                ("GET", case["operation_path"])
            )

            if operation is None or not operation.security_required:
                continue

            endpoint_row = next(
                row for row in endpoints
                if row["method"] == "GET"
                and row["path"] == case["operation_path"]
            )

            path = operation.concrete_path(case["path_parameters"])

            if path is None:
                _record_bola_evidence(
                    endpoint_row,
                    {"result": "skipped_missing_path_values"},
                )
                continue

            owner, owner_error = await _try_snapshot(
                active_client,
                operation,
                base_url,
                path,
                case["owner_token"],
            )

            other, other_error = await _try_snapshot(
                active_client,
                operation,
                base_url,
                path,
                case["other_token"],
            )

            case_evidence = {
                "owner_status": owner.status_code if owner else None,
                "other_status": other.status_code if other else None,
                "owner_body_bytes": len(owner.body_sample) if owner else None,
                "other_body_bytes": len(other.body_sample) if other else None,
            }
            if owner_error:
                case_evidence["owner_error"] = owner_error
            if other_error:
                case_evidence["other_error"] = other_error

            if owner is None or other is None:
                case_evidence["result"] = "incomplete"
                _record_bola_evidence(endpoint_row, case_evidence)
                continue

            if not 200 <= owner.status_code < 300:
                case_evidence["result"] = "owner_access_not_confirmed"
                _record_bola_evidence(endpoint_row, case_evidence)
                continue

            if not 200 <= other.status_code < 300:
                case_evidence["result"] = "other_account_denied"
                _record_bola_evidence(endpoint_row, case_evidence)
                continue

            equal_body = (
                owner.status_code == other.status_code
                and owner.body_hash == other.body_hash
                and bool(owner.body_sample)
                and not owner.body_truncated
                and not other.body_truncated
            )

            case_evidence["result"] = (
                "cross_account_access_confirmed"
                if equal_body
                else "cross_account_access_potential"
            )

            case_evidence["complete_bodies_equal"] = equal_body

            _record_bola_evidence(endpoint_row, case_evidence)

            findings.append(_finding(
                operation=operation,
                base_url=base_url,
                snapshot=other,
                title="Cross-account access to an owner-controlled object",
                category="bola",
                severity="high",
                status="confirmed" if equal_body else "potential",
                description="Two explicitly identified test accounts received successful responses for the same object ID attested as owned by the first account.",
                impact="An authenticated user may read another user's private object, leading to unauthorized disclosure.",
                remediation="Enforce object-level authorization on every read and filter the object query by both its identifier and the authenticated owner or permitted scope.",
                reproduction_steps=f"Using the owner test account, access {operation.path} with the supplied object ID; repeat with the distinct other test account. The scanner compares bounded response samples in memory and stores no response body.",
                note=f"Owner status={owner.status_code}; other status={other.status_code}; body fingerprints {'matched' if equal_body else 'differed'}",
            ))

        if rate_limit_operation:

            operation = by_path.get(
                ("GET", rate_limit_operation)
            )

            if operation and not operation.path_parameters:

                statuses: list[int] = []
                last_snapshot: ResponseSnapshot | None = None
                rate_limit_error: str | None = None

                for attempt in range(RATE_LIMIT_PROBES):

                    snapshot, rate_limit_error = await _try_snapshot(
                        active_client,
                        operation,
                        base_url,
                        operation.path,
                        bearer_token,
                    )

                    if snapshot is None:
                        break

                    last_snapshot = snapshot
                    statuses.append(snapshot.status_code)

                    if attempt < RATE_LIMIT_PROBES - 1:
                        await asyncio.sleep(0.2)

                endpoint_row = next(
                    (
                        row for row in endpoints
                        if row["method"] == "GET"
                        and row["path"] == rate_limit_operation
                    ),
                    None,
                )

                if endpoint_row is not None:

                    endpoint_row["rate_limit_evidence"] = json.dumps({
                        "requests": len(statuses),
                        "statuses": statuses,
                    })

                    _record_probe_error(
                        endpoint_row, "Rate-limit probe", rate_limit_error
                    )

                    if 429 in statuses:
                        endpoint_row["probe_status"] = "rate_limit_observed"

                    elif len(statuses) == RATE_LIMIT_PROBES:
                        endpoint_row["probe_status"] = "rate_limit_not_observed"

                    else:
                        endpoint_row["probe_status"] = "rate_limit_probe_incomplete"

                if (
                    len(statuses) == RATE_LIMIT_PROBES
                    and 429 not in statuses
                    and last_snapshot
                ):
                    findings.append(_finding(
                        operation=operation,
                        base_url=base_url,
                        snapshot=last_snapshot,
                        title="Rate limit was not observed during a low-volume verification",
                        category="rate_limiting",
                        severity="low",
                        confidence="low",
                        status="potential",
                        description=f"Three requests spaced 200 ms apart all avoided HTTP 429; this bounded check cannot establish the API's configured threshold.",
                        impact="If no effective rate limit exists, abusive clients may consume excessive API resources.",
                        remediation="Apply an appropriately scoped rate limit at the gateway or application layer and return HTTP 429 with a retry policy.",
                        reproduction_steps=f"Send three read-only requests to {operation.path}, spaced at 200 ms, and inspect for HTTP 429.",
                        note=f"Observed statuses: {statuses}",
                    ))

    finally:
        if owns_client:
            await active_client.__aexit__(None, None, None)

    unique_findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str, str, str, str]] = set()

    for finding in findings:

        key = (
            finding["category"],
            finding["endpoint"],
            finding["title"],
            finding["status"],
            finding["evidence"],
        )

        if key not in seen_findings:
            seen_findings.add(key)
            unique_findings.append(finding)

    return EngineResult(
        endpoints=endpoints,
        findings=unique_findings,
    )

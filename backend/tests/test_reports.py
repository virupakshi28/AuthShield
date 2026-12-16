import asyncio
import base64
import re
import zlib
from datetime import datetime, timezone

from app.ai_service import (
    AIProviderError,
    build_scan_evidence,
    deterministic_report_assessment,
    generate_report_assessment,
)
from app.models import DiscoveredEndpoint, FindingDetails, ScanFinding, SecurityScan
from app.reports import build_scan_report_data, create_scan_json, create_scan_pdf


def _endpoint(
    method: str,
    path: str,
    status: str,
    *,
    anonymous_status: int | None = None,
    probe_error: str | None = None,
    rate_limit_evidence: str = "",
    bola_evidence: str = "[]",
) -> DiscoveredEndpoint:
    return DiscoveredEndpoint(
        method=method,
        path=path,
        operation_id=f"{method.lower()}_{path.strip('/').replace('/', '_')}",
        probe_status=status,
        anonymous_status=anonymous_status,
        authenticated_status=None,
        authenticated_probe_status="not_provided",
        probe_error=probe_error,
        alternate_status=None,
        rate_limit_evidence=rate_limit_evidence,
        bola_evidence=bola_evidence,
    )


def _finding(title: str, severity: str, endpoint: str, status: str, finding_id: int) -> ScanFinding:
    return ScanFinding(
        id=finding_id,
        title=title,
        category="authentication",
        severity=severity,
        confidence="high",
        endpoint=endpoint,
        description=f"Scanner observed evidence for {title}.",
        evidence="Anonymous probe returned HTTP 200.",
        status=status,
        details=FindingDetails(
            impact=f"Recorded impact for {title}.",
            remediation=f"Recorded remediation for {title}.",
            reproduction_steps=f"Repeat the authorized GET check for {endpoint}.",
            request_evidence='{"method":"GET","body_sent":false}',
            response_evidence='{"status":200,"body_saved":false}',
        ),
    )


def _scan() -> SecurityScan:
    scan = SecurityScan(
        id=17,
        target_url="http://127.0.0.1:8000",
        status="completed_with_errors",
        findings_count=2,
        started_at=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc),
    )
    scan.endpoints = [
        _endpoint(
            "GET",
            "/private",
            "tested",
            anonymous_status=401,
            bola_evidence='[{"result":"other_account_denied","owner_status":200,"other_status":403}]',
        ),
        _endpoint("POST", "/transactions", "skipped_method"),
        _endpoint("GET", "/users/{user_id}", "skipped_missing_path_example"),
        _endpoint("GET", "/unavailable", "unreachable", probe_error="Connection failed"),
        _endpoint(
            "GET",
            "/quota",
            "rate_limit_probe_incomplete",
            anonymous_status=200,
            rate_limit_evidence='{"requests":2,"statuses":[200]}',
        ),
    ]
    scan.results = [
        _finding("Confirmed access-control issue", "high", "GET /private", "confirmed", 501),
        _finding("Potential input issue", "low", "GET /users/{user_id}", "potential", 502),
    ]
    return scan


def _pdf_text(pdf: bytes) -> str:
    content_streams = []
    for stream in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.DOTALL):
        try:
            decoded = base64.a85decode(stream.rstrip(b"\r\n"), adobe=True)
            content_streams.append(zlib.decompress(decoded))
        except (ValueError, zlib.error):
            continue
    return b"\n".join(content_streams).decode("cp1252", "replace")


def test_json_report_is_additive_and_separates_evidence_and_narrative():
    report = create_scan_json(_scan(), scan_number=3)

    assert report["report_version"] == 2
    assert report["scan"]["scan_number"] == 3
    assert report["report_information"]["scan_status"] == "completed_with_errors"
    assert report["report_information"]["target_url"] == "http://127.0.0.1:8000"
    assert report["ai_generation"]["status"] == "disabled"
    assert report["ai_generation"]["narrative_label"].startswith("Deterministic finding explanations")

    summary = report["executive_summary"]
    assert summary["severity_distribution"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 1,
        "informational": 0,
        "other": 0,
    }
    assert summary["overall_risk"] == "high"
    assert summary["fact_source"] == "Scanner-recorded scan data"

    coverage = report["coverage"]
    assert coverage["tested_operations"] == 1
    assert coverage["skipped_operations"] == 2
    assert coverage["unreachable_operations"] == 1
    assert report["scope_and_methodology"]["object_authorization_probe_operations"] == 1
    assert report["scope_and_methodology"]["rate_limit_probe_operations"] == 1
    assert [item["path"] for item in coverage["tested_endpoints"]] == ["/private"]
    assert coverage["tested_endpoints"][0]["bola_evidence"].startswith("[")
    assert [item["path"] for item in coverage["skipped_endpoints"]] == [
        "/transactions",
        "/users/{user_id}",
    ]
    assert coverage["skipped_endpoints"][0]["skip_reason"].startswith(
        "The operation was inventoried but not actively probed"
    )
    assert "required path parameter" in coverage["skipped_endpoints"][1]["skip_reason"]
    assert coverage["skipped_endpoints"][0]["skip_reason"] == (
        "The operation was inventoried but not actively probed because active "
        "probes are limited to GET."
    )
    assert coverage["skipped_endpoints"][1]["skip_reason"] == (
        "A required path parameter had no usable example or default value."
    )
    assert any(
        "Skipped POST /transactions: This operation was inventoried but not "
        "requested because active probes are restricted to GET."
        in limitation
        for limitation in coverage["limitations"]
    )
    missing_example = next(
        item
        for item in report["endpoint_analysis"]
        if item["path"] == "/users/{user_id}"
    )
    assert "user_id" in missing_example["probe_explanation"]
    assert "No primary bearer token was supplied" in missing_example[
        "authenticated_probe_explanation"
    ]
    compact_endpoint = next(
        item for item in report["endpoints"] if item["path"] == "/users/{user_id}"
    )
    assert compact_endpoint["probe_explanation"] == missing_example["probe_explanation"]
    assert {item["path"] for item in coverage["requires_further_testing"]} == {
        "/unavailable",
        "/quota",
    }

    confirmed, potential = report["findings"]
    assert confirmed["classification"] == "confirmed_vulnerability"
    assert confirmed["evidence"] == "Anonymous probe returned HTTP 200."
    assert confirmed["details"]["remediation"] == "Recorded remediation for Confirmed access-control issue."
    assert potential["classification"] == "finding_requires_validation"
    assert {item["basis"] for item in report["recommendations"]} >= {
        "confirmed_vulnerability",
        "finding_requires_validation",
        "coverage_gap",
    }


def test_zero_finding_report_is_bounded_and_does_not_infer_security():
    scan = _scan()
    scan.results = []
    scan.findings_count = 0

    report = create_scan_json(scan, scan_number=3)

    assert report["executive_summary"]["total_findings"] == 0
    assert report["executive_summary"]["overall_risk"] == "none"
    assert "did not identify a vulnerability finding" in report["zero_finding_assessment"]
    assert "not confirmation" in report["zero_finding_assessment"]
    assert "Not recorded in scan data; not inferred." == report["application_and_scope"]["application_purpose"]
    assert report["findings"] == []
    assert report["coverage"]["tested_operations"] == 1
    assert report["coverage"]["skipped_operations"] == 2
    assert any(item["kind"] == "authentication" for item in report["security_strengths"])
    assert all(item["basis"] != "confirmed_vulnerability" for item in report["recommendations"])


def test_pdf_uses_shared_report_data_and_separates_statuses_and_claim_sources():
    report = create_scan_pdf(_scan(), scan_number=3)
    text = _pdf_text(report)

    assert report.startswith(b"%PDF-")
    for expected in (
        "API SECURITY",
        "Scan status",
        "COMPLETED WITH ERRORS",
        "Narrative provenance:",
        "Scanner-recorded assessment metrics",
        r"Tested endpoints \(1\)",
        r"Skipped endpoints \(2\)",
        "Why it was skipped / what to do next",
        "active probes are restricted to GET",
        "No usable example or default was available for path",
        r"parameter\(s\): user_id",
        "Add representative examples or defaults",
        "rerun the scan.",
        r"Endpoints requiring further testing \(2\)",
        "Recorded optional probe results",
        "other_account_denied",
        "HTTP statuses: 200",
        "CONFIRMED VULNERABILITY",
        "FINDING REQUIRES VALIDATION",
        "Technical evidence: scanner-recorded evidence",
        "Positive Security Observations",
        "AuthShield | API Security Assessment",
        "Page 1",
    ):
        assert expected in text
    assert "Purpose: Not recorded in scan data; not inferred." in text


def test_report_uses_complete_deterministic_content_when_ollama_fails():
    class UnavailableProvider:
        model = "local-test-model"

        async def generate(self, *_args, **_kwargs):
            raise AIProviderError("Local model unavailable.")

    scan = _scan()
    evidence = build_scan_evidence(scan, scan_number=3)
    generation = asyncio.run(generate_report_assessment(evidence, UnavailableProvider()))
    report = create_scan_json(scan, scan_number=3, generation=generation)

    assert generation.status == "fallback"
    assert report["ai_generation"]["narrative_label"].startswith("Deterministic finding explanations")
    assert "unavailable" in report["ai_generation"]["narrative_label"]
    assert len(report["findings"]) == 2
    assert report["coverage"]["tested_endpoints"]
    assert report["coverage"]["skipped_endpoints"]
    assert report["recommendations"]
    assert report["executive_summary"]["narrative"]
    pdf = _pdf_text(create_scan_pdf(scan, scan_number=3, generation=generation))
    assert "Security Findings" in pdf
    assert "Deterministic finding explanations" in pdf
    assert "Prioritized Recommendations" in pdf


def test_finding_details_follow_source_ids_when_evidence_is_reordered(monkeypatch):
    scan = _scan()
    evidence = build_scan_evidence(scan, scan_number=3)
    evidence.findings.reverse()
    monkeypatch.setattr("app.reports.build_scan_evidence", lambda *_args, **_kwargs: evidence)

    report = build_scan_report_data(scan, scan_number=3).document

    assert [finding["title"] for finding in report["findings"]] == [
        "Potential input issue",
        "Confirmed access-control issue",
    ]
    assert report["findings"][0]["id"] == 502
    assert report["findings"][0]["details"]["remediation"] == "Recorded remediation for Potential input issue."
    assert report["findings"][0]["details"]["request_evidence"] == '{"method":"GET","body_sent":false}'
    assert report["findings"][1]["id"] == 501
    assert report["findings"][1]["details"]["remediation"] == "Recorded remediation for Confirmed access-control issue."
    assert "source_id" not in evidence.model_dump()["findings"][0]


def test_missing_source_record_does_not_attach_other_finding_details(monkeypatch):
    scan = _scan()
    evidence = build_scan_evidence(scan, scan_number=3)
    evidence.findings[0].source_id = 999
    monkeypatch.setattr("app.reports.build_scan_evidence", lambda *_args, **_kwargs: evidence)

    report = build_scan_report_data(scan, scan_number=3).document

    assert report["findings"][0]["title"] == "Confirmed access-control issue"
    assert report["findings"][0]["id"] == 999
    assert report["findings"][0]["source_record_available"] is False
    assert report["findings"][0]["details"] is None


def test_zero_finding_report_does_not_publish_invented_ai_claims():
    scan = _scan()
    scan.results = []
    scan.findings_count = 0
    evidence = build_scan_evidence(scan, scan_number=3)

    class InventingProvider:
        model = "local-test-model"

        async def generate(self, _system_prompt, _payload, response_model, _allowed_refs):
            assessment = deterministic_report_assessment(evidence).model_dump()
            assessment.update({
                "executive_summary": "The API includes a billing service at GET /billing.",
                "application_overview": "This is a retail payment application.",
                "scope_methodology": "POST and DELETE operations were tested.",
                "coverage_analysis": "Every endpoint is protected.",
                "zero_finding_assessment": "The entire API is secure.",
                "conclusion": "No vulnerabilities exist anywhere.",
            })
            return response_model.model_validate(assessment)

    generation = asyncio.run(generate_report_assessment(evidence, InventingProvider()))
    report = create_scan_json(scan, scan_number=3, generation=generation)
    serialized = repr(report)

    assert generation.status == "generated"
    assert report["ai_generation"]["narrative_used"] is False
    assert report["application_and_scope"]["application_purpose"] == "Not recorded in scan data; not inferred."
    assert "The API includes a billing service" not in serialized
    assert "retail payment application" not in serialized
    assert "POST and DELETE operations were tested" not in serialized
    assert "Every endpoint is protected" not in serialized
    assert "The entire API is secure" not in serialized
    assert "No vulnerabilities exist anywhere" not in serialized
    pdf_text = _pdf_text(create_scan_pdf(scan, scan_number=3, generation=generation))
    assert "The entire API is secure" not in pdf_text
    assert "No vulnerabilities exist anywhere" not in pdf_text

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from app.ai_service import (
    ReportGeneration,
    ScanEvidence,
    build_scan_evidence,
    deterministic_report_assessment,
)
from app.endpoint_explanations import (
    explain_authenticated_probe_status,
    explain_probe_status,
)
from app.models import SecurityScan

RISK_DESCRIPTIONS = {
    "critical": "Critical risk: immediate review is warranted; exploitation may cause severe compromise or broad data exposure.",
    "high": "High risk: prioritize remediation because exploitation could expose protected data or bypass key controls.",
    "medium": "Medium risk: investigate and remediate in the normal security workflow; impact depends on deployment context.",
    "low": "Low risk: address as defense-in-depth or operational hardening when appropriate.",
    "unclassified": "One or more findings use a severity value that is not recognized by this report; review them manually.",
}
OWASP_REFERENCES = {
    "authentication": "OWASP API Security Top 10 2023 — API2: Broken Authentication",
    "bola": "OWASP API Security Top 10 2023 — API1: Broken Object Level Authorization",
    "rate_limiting": "OWASP API Security Top 10 2023 — API4: Unrestricted Resource Consumption",
}
CONFIDENTIALITY = "Confidential — Authorized recipients only"
TESTED_OPERATION_STATUSES = {
    "tested",
    "rate_limit_observed",
    "rate_limit_not_observed",
}
SKIP_REASONS = {
    "skipped_method": "The operation was inventoried but not actively probed because active probes are limited to GET.",
    "skipped_probe_budget": "The configured per-scan GET probe budget was reached.",
    "skipped_missing_path_example": "A required path parameter had no usable example or default value.",
}


@dataclass(frozen=True)
class ScanReportData:
    evidence: ScanEvidence
    generation: ReportGeneration
    document: dict[str, Any]


def _report_generation(
    scan: SecurityScan,
    scan_number: int | None,
    generation: ReportGeneration | None,
) -> tuple[ScanEvidence, ReportGeneration]:
    evidence = build_scan_evidence(scan, scan_number)
    if generation is not None:
        return evidence, generation
    return evidence, ReportGeneration(
        assessment=deterministic_report_assessment(evidence),
        status="disabled",
        provider=None,
        model=None,
        detail="Deterministic report content was used.",
    )


def _finding_refs_by_endpoint(evidence: ScanEvidence, endpoint: str) -> list[str]:
    return [
        finding.ref
        for finding in evidence.findings
        if finding.endpoint == endpoint
    ]


def _auth_behavior(operation) -> str:
    if operation.anonymous_status is not None:
        anonymous = f"Anonymous HTTP {operation.anonymous_status}"
    else:
        anonymous = "No anonymous HTTP response recorded"
    if operation.authenticated_status is not None:
        authenticated = f"authenticated HTTP {operation.authenticated_status}"
    elif operation.authenticated_probe_status == "not_provided":
        authenticated = "no authenticated credential supplied"
    elif operation.authenticated_probe_status == "failed":
        authenticated = "authenticated probe failed"
    else:
        authenticated = "no authenticated response recorded"
    return f"{anonymous}; {authenticated}."


def _endpoint_analysis(evidence: ScanEvidence) -> list[dict[str, Any]]:
    result = []
    for operation in evidence.operations:
        ref = f"{operation.method} {operation.path}"
        is_tested = operation.status in TESTED_OPERATION_STATUSES
        is_skipped = operation.status.startswith("skipped_")
        result.append({
            "ref": operation.ref,
            "method": operation.method,
            "path": operation.path,
            "operation_id": operation.operation_id,
            "test_status": operation.status,
            "status_group": (
                "tested" if is_tested
                else "skipped" if is_skipped
                else "requires_further_testing"
            ),
            "skip_reason": (
                _skip_reason(operation.status) if is_skipped else None
            ),
            "probe_explanation": explain_probe_status(
                operation.status,
                operation.path,
                operation.anonymous_status,
            ),
            "authenticated_probe_explanation": explain_authenticated_probe_status(
                operation.authenticated_probe_status,
                operation.status,
                operation.authenticated_status,
                operation.probe_error,
            ),
            "data_source": "Scanner-recorded endpoint data",
            "response": {
                "anonymous": operation.anonymous_status,
                "authenticated": operation.authenticated_status,
                "alternate": operation.alternate_status,
            },
            "authentication_behavior": _auth_behavior(operation),
            "probe_error": operation.probe_error,
            "rate_limit_evidence": operation.rate_limit_evidence,
            "bola_evidence": operation.bola_evidence,
            "security_observations": operation.probe_error or "",
            "related_findings": _finding_refs_by_endpoint(evidence, ref),
            "evidence_refs": [operation.ref],
        })
    return result


def _narrative_label(generation: ReportGeneration, findings_count: int) -> str:
    if not findings_count:
        return "No AI-generated explanations included; no findings were recorded."
    if generation.status == "generated":
        model = f" ({generation.model})" if generation.model else ""
        return f"AI-generated beginner-friendly finding explanations — local Ollama{model}"
    if generation.status == "fallback":
        return "Deterministic finding explanations — local AI generation unavailable"
    return "Deterministic finding explanations — AI generation disabled"


def _skip_reason(status: str) -> str:
    return SKIP_REASONS.get(
        status,
        f"The scanner recorded status {status!r}; no more specific reason is available.",
    )


def _has_recorded_probe_evidence(value: str, empty_value: Any) -> bool:
    if not value:
        return False
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return True
    return parsed != empty_value


def _coverage_limitations(endpoint_analysis: list[dict[str, Any]]) -> list[str]:
    limitations = [
        "Only bounded, read-only GET operations are actively probed; other methods are inventoried, not actively tested.",
        "Observed responses and authentication behavior apply only to the requests and credentials recorded for this scan.",
        "The original OpenAPI document, title, version, full security-scheme definitions, and complete operation parameter metadata are not retained.",
    ]
    for endpoint in endpoint_analysis:
        if endpoint["status_group"] == "skipped":
            limitations.append(
                f"Skipped {endpoint['method']} {endpoint['path']}: "
                f"{endpoint['probe_explanation']}"
            )
        elif endpoint["test_status"] == "unreachable":
            detail = f" ({endpoint['probe_error']})" if endpoint["probe_error"] else ""
            limitations.append(
                f"Could not complete the probe for {endpoint['method']} {endpoint['path']}{detail}."
            )
        elif endpoint["test_status"] == "rate_limit_probe_incomplete":
            limitations.append(
                f"Rate-limit verification was incomplete for {endpoint['method']} {endpoint['path']}."
            )
        if endpoint["test_status"] in TESTED_OPERATION_STATUSES and (
            endpoint["authentication_behavior"].endswith("no authenticated credential supplied.")
        ):
            limitations.append(
                f"No authenticated credential was supplied for {endpoint['method']} {endpoint['path']}."
            )
    return list(dict.fromkeys(limitations))


def _report_recommendations(
    evidence: ScanEvidence,
    endpoint_analysis: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    recommendations = []
    for finding in evidence.findings:
        severity = finding.severity.lower()
        priority = (
            "immediate" if severity in {"critical", "high"}
            else "short_term" if severity == "medium"
            else "planned"
        )
        confirmed = finding.status.lower() == "confirmed"
        recommendations.append({
            "priority": priority,
            "basis": "confirmed_vulnerability" if confirmed else "finding_requires_validation",
            "finding_ref": finding.ref,
            "title": finding.title,
            "severity": finding.severity,
            "endpoint": finding.endpoint,
            "recommendation": finding.remediation or (
                "Validate the finding against the recorded evidence and determine an appropriate remediation."
            ),
        })

    for endpoint in endpoint_analysis:
        if endpoint["status_group"] == "skipped":
            recommendations.append({
                "priority": "testing",
                "basis": "coverage_gap",
                "finding_ref": None,
                "title": f"Further testing needed: {endpoint['method']} {endpoint['path']}",
                "severity": None,
                "endpoint": f"{endpoint['method']} {endpoint['path']}",
                "recommendation": endpoint["skip_reason"],
            })
        elif endpoint["status_group"] == "requires_further_testing":
            status = endpoint["test_status"]
            recommendation = (
                "Investigate reachability and repeat the authorized probe."
                if status == "unreachable"
                else "Complete the configured rate-limit verification before drawing conclusions."
                if status == "rate_limit_probe_incomplete"
                else f"Review the recorded {status} status; no completed test is evidenced."
            )
            recommendations.append({
                "priority": "testing",
                "basis": "coverage_gap",
                "finding_ref": None,
                "title": f"Further testing needed: {endpoint['method']} {endpoint['path']}",
                "severity": None,
                "endpoint": f"{endpoint['method']} {endpoint['path']}",
                "recommendation": recommendation,
            })
    return recommendations


def _severity_distribution(evidence: ScanEvidence) -> dict[str, int]:
    return {
        "critical": sum(item.severity.lower() == "critical" for item in evidence.findings),
        "high": sum(item.severity.lower() == "high" for item in evidence.findings),
        "medium": sum(item.severity.lower() == "medium" for item in evidence.findings),
        "low": sum(item.severity.lower() == "low" for item in evidence.findings),
        "informational": sum(item.severity.lower() in {"info", "informational"} for item in evidence.findings),
        "other": sum(
            item.severity.lower() not in {"critical", "high", "medium", "low", "info", "informational"}
            for item in evidence.findings
        ),
    }


def _overall_risk(distribution: dict[str, int]) -> str:
    for severity in ("critical", "high", "medium", "low"):
        if distribution[severity]:
            return severity
    return "unclassified" if distribution.get("other", 0) else "none"


def _owasp_reference(category: str) -> str | None:
    return OWASP_REFERENCES.get(category.lower())


def build_scan_report_data(
    scan: SecurityScan,
    scan_number: int | None = None,
    generation: ReportGeneration | None = None,
) -> ScanReportData:
    evidence, generation = _report_generation(scan, scan_number, generation)
    assessment = deterministic_report_assessment(evidence)
    narrative_label = _narrative_label(generation, evidence.findings_count)
    generated_analyses = {
        item.finding_ref: item
        for item in generation.assessment.finding_analyses
    }
    endpoint_analysis = _endpoint_analysis(evidence)
    findings = []
    source_findings_by_id = {
        item.id: item
        for item in scan.results or []
        if item.id is not None
    }
    for finding in evidence.findings:
        source_finding = (
            source_findings_by_id.get(finding.source_id)
            if finding.source_id is not None
            else None
        )
        source_details = source_finding.details if source_finding else None
        analysis = generated_analyses.get(finding.ref)
        safe_reproduction = finding.reproduction_steps or "No reproduction details were recorded."
        safe_impact = finding.impact or "No security impact detail was recorded."
        safe_recommendations = (
            [finding.remediation]
            if finding.remediation
            else ["Review the recorded evidence and determine an appropriate remediation."]
        )
        analysis_data = {
            "simple_explanation": (
                analysis.simple_explanation
                if analysis and generation.status == "generated"
                else finding.description or "The scanner recorded this finding; review its evidence."
            ),
            "attack_scenario": safe_reproduction,
            "business_impact": safe_impact,
            "secure_coding_recommendations": safe_recommendations,
            "evidence_refs": [finding.ref],
            "simple_explanation_source": (
                narrative_label
                if analysis and generation.status == "generated"
                else "Scanner-recorded finding description"
            ),
            "attack_scenario_source": "Scanner-recorded reproduction steps",
            "business_impact_source": "Scanner-recorded finding details",
            "recommendations_source": "Scanner-recorded remediation",
        }
        findings.append({
            "id": source_finding.id if source_finding else finding.source_id,
            "source_record_available": source_finding is not None,
            "ref": finding.ref,
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
            "classification": (
                "confirmed_vulnerability"
                if finding.status.lower() == "confirmed"
                else "finding_requires_validation"
            ),
            "evidence_source": "Scanner-recorded finding data",
            "endpoint": finding.endpoint,
            "description": finding.description,
            "technical_explanation": finding.description,
            "technical_explanation_source": "Scanner-recorded description",
            "beginner_explanation": analysis_data["simple_explanation"],
            "analysis_source": analysis_data["simple_explanation_source"],
            "evidence": finding.evidence,
            "cvss_score": None,
            "cvss_note": "CVSS was not calculated; no supported scoring method is recorded in this scan.",
            "owasp_reference": _owasp_reference(finding.category),
            "analysis": analysis_data,
            "details": {
                "impact": source_details.impact,
                "remediation": source_details.remediation,
                "reproduction_steps": source_details.reproduction_steps,
                "request_evidence": source_details.request_evidence,
                "response_evidence": source_details.response_evidence,
            } if source_details else None,
            "details_source": "Scanner-recorded finding details",
        })

    distribution = _severity_distribution(evidence)
    overall_risk = _overall_risk(distribution)
    generation_time = datetime.now(timezone.utc).isoformat()
    skipped_statuses = sorted({item.status for item in evidence.operations if item.status.startswith("skipped_")})
    coverage_limitations = _coverage_limitations(endpoint_analysis)
    tested_endpoints = [
        item for item in endpoint_analysis if item["status_group"] == "tested"
    ]
    skipped_endpoints = [
        item for item in endpoint_analysis if item["status_group"] == "skipped"
    ]
    further_testing_endpoints = [
        item for item in endpoint_analysis if item["status_group"] == "requires_further_testing"
    ]
    credentialed_operations = sum(
        item.authenticated_probe_status == "completed" for item in evidence.operations
    )
    rate_limit_probe_operations = sum(
        bool(item.rate_limit_evidence) for item in evidence.operations
    )
    object_authorization_probe_operations = sum(
        _has_recorded_probe_evidence(item.bola_evidence, [])
        for item in evidence.operations
    )
    report_document = {
        "report_version": 2,
        "report": {
            "title": "API Security Assessment Report",
            "generated_at": generation_time,
            "confidentiality": CONFIDENTIALITY,
        },
        "report_information": {
            "brand": "AuthShield",
            "title": "API Security Assessment Report",
            "scan_number": scan_number if scan_number is not None else scan.id,
            "target_url": evidence.target_url,
            "scan_date": evidence.started_at,
            "scan_status": evidence.status,
            "report_generated_at": generation_time,
            "confidentiality": CONFIDENTIALITY,
        },
        "scan": {
            "id": scan.id,
            "scan_number": scan_number if scan_number is not None else scan.id,
            "target_url": evidence.target_url,
            "status": evidence.status,
            "started_at": evidence.started_at,
            "findings_count": evidence.findings_count,
        },
        "executive_summary": {
            "narrative": assessment.executive_summary,
            "total_findings": evidence.findings_count,
            "severity_distribution": distribution,
            "overall_risk": overall_risk,
            "risk_description": RISK_DESCRIPTIONS.get(overall_risk, "No vulnerability findings were recorded."),
            "fact_source": "Scanner-recorded scan data",
            "narrative_source": "Deterministic scanner-derived summary",
        },
        "application_overview": assessment.application_overview,
        "application_overview_source": "Deterministic scanner-derived overview",
        "application_and_scope": {
            "target_url": evidence.target_url,
            "application_purpose": "Not recorded in scan data; not inferred.",
            "openapi_metadata": "The source document metadata and full specification are not retained with the scan.",
            "inventory_limitation": (
                "Only operations retained in the scan inventory can be reported; operations absent from that "
                "inventory cannot be identified as excluded."
            ),
            "included_operations": [
                {
                    "method": item["method"],
                    "path": item["path"],
                    "operation_id": item["operation_id"],
                    "active_test_status": item["test_status"],
                }
                for item in endpoint_analysis
            ],
            "excluded_from_active_testing": [
                {
                    "method": item["method"],
                    "path": item["path"],
                    "reason": item["skip_reason"],
                }
                for item in skipped_endpoints
            ],
            "narrative": assessment.application_overview,
            "narrative_source": "Deterministic scanner-derived overview",
        },
        "scope_and_methodology": {
            "narrative": assessment.scope_methodology,
            "narrative_source": "Deterministic scanner-derived methodology",
            "target_url": evidence.target_url,
            "openapi_metadata": "Not retained with the scan record.",
            "http_methods_discovered": sorted({item.method for item in evidence.operations}),
            "discovered_operations": evidence.discovered_operations,
            "tested_operations": evidence.tested_operations,
            "skipped_operations": evidence.skipped_operations,
            "skipped_statuses": skipped_statuses,
            "unreachable_operations": evidence.unreachable_operations,
            "credentialed_operations": credentialed_operations,
            "rate_limit_probe_operations": rate_limit_probe_operations,
            "object_authorization_probe_operations": object_authorization_probe_operations,
            "active_probe_scope": "Bounded read-only GET requests; non-GET operations were not actively probed.",
            "methodology": [
                "The scanner imports the supported operations from the supplied OpenAPI inventory.",
                "It performs bounded, read-only GET probes; non-GET operations are inventoried but not actively probed.",
                "GET operations beyond the per-scan probe budget are skipped, as are parameterized GET operations without a usable path example.",
                "Credentialed, alternate-account authorization, and rate-limit checks are only reported when recorded in scan data.",
                f"Recorded optional probes: {credentialed_operations} credentialed, {object_authorization_probe_operations} object-authorization, and {rate_limit_probe_operations} rate-limit operation(s).",
                "Response observations are limited to the bounded requests and response samples recorded by the scanner.",
            ],
        },
        "coverage": {
            "analysis": assessment.coverage_analysis,
            "analysis_source": "Deterministic scanner-derived coverage summary",
            "discovered_operations": evidence.discovered_operations,
            "tested_operations": evidence.tested_operations,
            "skipped_operations": evidence.skipped_operations,
            "unreachable_operations": evidence.unreachable_operations,
            "tested_endpoints": tested_endpoints,
            "skipped_endpoints": skipped_endpoints,
            "requires_further_testing": further_testing_endpoints,
            "skipped_statuses": skipped_statuses,
            "limitations": coverage_limitations,
        },
        "endpoint_analysis": endpoint_analysis,
        "findings": findings,
        "security_strengths": [
            {
                **item.model_dump(),
                "observation_source": "Scanner-recorded evidence",
                "explanation_source": "Deterministic scanner-derived explanation",
            }
            for item in assessment.security_strengths
        ],
        "zero_finding_assessment": assessment.zero_finding_assessment,
        "zero_finding_assessment_source": "Deterministic scanner-derived assessment",
        "risk_assessment": {
            "overall_risk": overall_risk,
            "severity_distribution": distribution,
            "cvss_scores_calculated": False,
            "coverage_analysis": assessment.coverage_analysis,
            "coverage_analysis_source": "Deterministic scanner-derived coverage summary",
        },
        "recommendations": _report_recommendations(evidence, endpoint_analysis),
        "remediation_roadmap": {
            "immediate": assessment.immediate_actions,
            "short_term": assessment.short_term_actions,
            "long_term": assessment.long_term_actions,
            "narrative_source": "Deterministic scanner-derived recommendations",
        },
        "conclusion": assessment.conclusion,
        "conclusion_source": "Deterministic scanner-derived conclusion",
        "ai_generation": {
            "status": generation.status,
            "narrative_label": narrative_label,
            "narrative_used": generation.status == "generated" and evidence.findings_count > 0,
            "provider": generation.provider,
            "model": generation.model,
            "generated_at": generation_time,
            "external_data_shared": False,
            "detail": generation.detail,
        },
        "endpoints": [
            {
                "method": endpoint.method,
                "path": endpoint.path,
                "operation_id": endpoint.operation_id,
                "probe_status": endpoint.status,
                "probe_explanation": explain_probe_status(
                    endpoint.status,
                    endpoint.path,
                    endpoint.anonymous_status,
                ),
                "anonymous_status": endpoint.anonymous_status,
                "authenticated_status": endpoint.authenticated_status,
                "authenticated_probe_status": endpoint.authenticated_probe_status,
                "authenticated_probe_explanation": explain_authenticated_probe_status(
                    endpoint.authenticated_probe_status,
                    endpoint.status,
                    endpoint.authenticated_status,
                    endpoint.probe_error,
                ),
                "alternate_status": endpoint.alternate_status,
                "rate_limit_evidence": endpoint.rate_limit_evidence,
                "bola_evidence": endpoint.bola_evidence,
            }
            for endpoint in evidence.operations
        ],
    }
    return ScanReportData(
        evidence=evidence,
        generation=generation,
        document=report_document,
    )


def create_scan_json(
    scan: SecurityScan,
    scan_number: int | None = None,
    generation: ReportGeneration | None = None,
) -> dict[str, Any]:
    return build_scan_report_data(scan, scan_number, generation).document


def _paragraph(value: str, style: ParagraphStyle) -> Paragraph:
    pdf_compatible = (value or "Not provided").encode("cp1252", "replace").decode("cp1252")
    safe = escape(pdf_compatible).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _draw_page(canvas, document) -> None:
    canvas.saveState()
    page_width, page_height = A4
    if document.page > 1:
        canvas.setStrokeColor(colors.HexColor("#d4dde5"))
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, page_height - 13 * mm, page_width - 18 * mm, page_height - 13 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52616d"))
        canvas.drawString(18 * mm, page_height - 10 * mm, "AuthShield | API Security Assessment")
        canvas.drawRightString(page_width - 18 * mm, page_height - 10 * mm, "CONFIDENTIAL")
    canvas.setStrokeColor(colors.HexColor("#d4dde5"))
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 13 * mm, page_width - 18 * mm, 13 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#52616d"))
    canvas.drawString(18 * mm, 9 * mm, CONFIDENTIALITY)
    canvas.drawRightString(page_width - 18 * mm, 9 * mm, f"Page {document.page}")
    canvas.restoreState()


class _AssessmentDocument(BaseDocTemplate):
    def afterFlowable(self, flowable) -> None:
        if not isinstance(flowable, Paragraph):
            return
        if flowable.style.name not in {"SectionHeading", "SubsectionHeading"}:
            return
        level = 0 if flowable.style.name == "SectionHeading" else 1
        self.notify("TOCEntry", (level, flowable.getPlainText(), self.page))


def _table_paragraph(value: Any, style: ParagraphStyle) -> Paragraph:
    return _paragraph(str(value) if value is not None else "—", style)


def create_scan_pdf(
    scan: SecurityScan,
    scan_number: int | None = None,
    generation: ReportGeneration | None = None,
) -> bytes:
    report_bundle = build_scan_report_data(scan, scan_number, generation)
    report_data = report_bundle.document
    output = BytesIO()
    page_width, page_height = A4
    left_margin = 18 * mm
    right_margin = 18 * mm
    top_margin = 19 * mm
    bottom_margin = 19 * mm
    document = _AssessmentDocument(
        output,
        pagesize=A4,
        leftMargin=left_margin,
        rightMargin=right_margin,
        topMargin=top_margin,
        bottomMargin=bottom_margin,
        title=f"AuthShield API Security Assessment {report_data['scan']['scan_number']}",
        author="AuthShield",
    )
    frame = Frame(
        left_margin,
        bottom_margin,
        page_width - left_margin - right_margin,
        page_height - top_margin - bottom_margin,
        id="assessment",
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
    )
    document.addPageTemplates(PageTemplate(id="assessment", frames=frame, onPage=_draw_page))
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="Brand",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=22,
        textColor=colors.HexColor("#087b61"),
        spaceAfter=12,
    ))
    styles.add(ParagraphStyle(
        name="CoverTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=25,
        leading=31,
        alignment=0,
        textColor=colors.HexColor("#142b3b"),
        spaceAfter=18,
    ))
    styles.add(ParagraphStyle(
        name="CoverMetadata",
        parent=styles["Normal"],
        fontSize=11,
        leading=17,
        textColor=colors.HexColor("#334155"),
    ))
    styles.add(ParagraphStyle(
        name="FrontMatterHeading",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#142b3b"),
        spaceAfter=14,
    ))
    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#142b3b"),
        spaceBefore=8,
        spaceAfter=9,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="SubsectionHeading",
        parent=styles["Heading2"],
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#087b61"),
        spaceBefore=7,
        spaceAfter=5,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="ReportBody",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        spaceAfter=6,
        textColor=colors.HexColor("#243746"),
    ))
    styles.add(ParagraphStyle(
        name="TableBody",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#243746"),
    ))
    styles.add(ParagraphStyle(
        name="TableHeader",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=7.2,
        leading=9,
        textColor=colors.white,
    ))
    styles.add(ParagraphStyle(
        name="ReportNote",
        parent=styles["BodyText"],
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#52616d"),
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#142b3b"),
        spaceBefore=6,
        spaceAfter=5,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="TOCLevel1",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=16,
        textColor=colors.HexColor("#142b3b"),
        leftIndent=0,
        firstLineIndent=0,
        spaceBefore=4,
    ))
    styles.add(ParagraphStyle(
        name="TOCLevel2",
        parent=styles["Normal"],
        fontSize=8,
        leading=12,
        textColor=colors.HexColor("#52616d"),
        leftIndent=14,
        firstLineIndent=0,
    ))
    styles.add(ParagraphStyle(
        name="Evidence",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=7,
        leading=9,
        leftIndent=5,
        rightIndent=5,
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=6,
        spaceAfter=8,
    ))

    report_information = report_data["report_information"]
    scan_display_number = report_information["scan_number"]
    narrative_label = report_data["ai_generation"]["narrative_label"]
    distribution = report_data["executive_summary"]["severity_distribution"]
    overall_risk = report_data["executive_summary"]["overall_risk"]
    coverage = report_data["coverage"]

    def section(title: str) -> Paragraph:
        return Paragraph(escape(title), styles["SectionHeading"])

    def subsection(title: str) -> Paragraph:
        return Paragraph(escape(title), styles["SubsectionHeading"])

    def bullet_list(items: list[str]) -> list[Paragraph]:
        if not items:
            return [_paragraph("No evidence-backed actions were generated for this priority.", styles["ReportBody"])]
        return [_paragraph(f"• {item}", styles["ReportBody"]) for item in items]

    def severity_colour(severity: str) -> colors.Color:
        return {
            "critical": colors.HexColor("#7f1d1d"),
            "high": colors.HexColor("#b91c1c"),
            "medium": colors.HexColor("#b45309"),
            "low": colors.HexColor("#1d4ed8"),
            "informational": colors.HexColor("#475569"),
        }.get(severity.lower(), colors.HexColor("#52616d"))

    def display_datetime(value: str) -> str:
        if not value:
            return "Not recorded"
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def make_endpoint_table(
        headers: tuple[str, ...],
        rows: list[list[Any]],
        widths: list[float],
    ) -> Table:
        table_rows = [[_table_paragraph(value, styles["TableHeader"]) for value in headers]]
        table_rows.extend([
            [_table_paragraph(value, styles["TableBody"]) for value in row]
            for row in rows
        ])
        return Table(
            table_rows,
            colWidths=widths,
            repeatRows=1,
            splitByRow=1,
            hAlign="LEFT",
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142b3b")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f8")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]),
        )

    def endpoint_status_text(endpoint: dict[str, Any]) -> str:
        response = endpoint["response"]
        return (
            f"Anonymous: {response['anonymous'] if response['anonymous'] is not None else '—'}; "
            f"authenticated: {response['authenticated'] if response['authenticated'] is not None else '—'}; "
            f"alternate: {response['alternate'] if response['alternate'] is not None else '—'}"
        )

    def endpoint_findings_text(endpoint: dict[str, Any]) -> str:
        return ", ".join(endpoint["related_findings"]) or "None recorded"

    def optional_probe_summary(value: str, kind: str) -> str:
        if not value:
            return "Not recorded"
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return f"Recorded evidence: {value}"
        if kind == "rate_limit" and isinstance(parsed, dict):
            statuses = parsed.get("statuses")
            if isinstance(statuses, list):
                rendered_statuses = ", ".join(str(status) for status in statuses) or "none"
                return f"{parsed.get('requests', len(statuses))} request(s); HTTP statuses: {rendered_statuses}"
        if kind == "object_authorization" and isinstance(parsed, list):
            if not parsed:
                return "No case evidence recorded"
            cases = []
            for case in parsed:
                if not isinstance(case, dict):
                    cases.append(str(case))
                    continue
                owner = case.get("owner_status")
                other = case.get("other_status")
                statuses = (
                    f"; owner HTTP {owner}" if owner is not None else ""
                ) + (
                    f"; other HTTP {other}" if other is not None else ""
                )
                cases.append(f"{case.get('result', 'Recorded case')}{statuses}")
            return "; ".join(cases)
        return json.dumps(parsed, ensure_ascii=True)

    started_at = report_information["scan_date"]
    scan_status = report_information["scan_status"]
    status_colour = (
        "#b45309" if scan_status == "completed_with_errors"
        else "#087b61" if scan_status == "completed"
        else "#52616d"
    )
    story = [
        Spacer(1, 23 * mm),
        Paragraph("AuthShield", styles["Brand"]),
        Paragraph("API SECURITY<br/>ASSESSMENT REPORT", styles["CoverTitle"]),
        _paragraph(report_information["confidentiality"], styles["ReportBody"]),
        Spacer(1, 12 * mm),
        Table(
            [
                [_table_paragraph("Assessment target", styles["CoverMetadata"]), _table_paragraph(report_information["target_url"], styles["CoverMetadata"])],
                [_table_paragraph("Scan number", styles["CoverMetadata"]), _table_paragraph(f"Scan #{scan_display_number}", styles["CoverMetadata"])],
                [_table_paragraph("Scan date", styles["CoverMetadata"]), _table_paragraph(display_datetime(started_at), styles["CoverMetadata"])],
                [_table_paragraph("Scan status", styles["CoverMetadata"]), Paragraph(f'<font color="{status_colour}"><b>{escape(scan_status.replace("_", " ").upper())}</b></font>', styles["CoverMetadata"])],
                [_table_paragraph("Report generated", styles["CoverMetadata"]), _table_paragraph(display_datetime(report_information["report_generated_at"]), styles["CoverMetadata"])],
            ],
            colWidths=[43 * mm, 125 * mm],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eaf3f1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cad8d5")),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d6e0de")),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]),
        ),
        Spacer(1, 10 * mm),
        _paragraph(
            "This assessment reports observations from the recorded scan only. It is not a certification "
            "that the application or API is secure.",
            styles["ReportBody"],
        ),
        _paragraph(
            f"Narrative provenance: {narrative_label}. Endpoint inventory, statuses, and evidence are "
            "reported separately from generated explanations.",
            styles["ReportNote"],
        ),
        PageBreak(),
        Paragraph("Table of Contents", styles["FrontMatterHeading"]),
    ]
    toc = TableOfContents()
    toc.levelStyles = [styles["TOCLevel1"], styles["TOCLevel2"]]
    toc.dotsMinLevel = 0
    story.extend([toc, PageBreak()])

    story.extend([
        section("Executive Summary"),
        _paragraph(
            f"Narrative source: {report_data['executive_summary']['narrative_source']}",
            styles["ReportNote"],
        ),
        _paragraph(report_data["executive_summary"]["narrative"], styles["ReportBody"]),
        _paragraph(
            "Scanner-recorded assessment metrics",
            styles["SubsectionHeading"],
        ),
        _paragraph(
            f"Overall risk: {overall_risk.upper()}. "
            + RISK_DESCRIPTIONS.get(overall_risk, "No vulnerability findings were recorded."),
            styles["ReportBody"],
        ),
        _paragraph(
            f"Discovered: {coverage['discovered_operations']}; tested: {coverage['tested_operations']}; "
            f"skipped: {coverage['skipped_operations']}; unreachable: {coverage['unreachable_operations']}; "
            f"findings: {report_data['executive_summary']['total_findings']}.",
            styles["ReportBody"],
        ),
        section("Application and Scope"),
        _paragraph(
            f"Application overview source: {report_data['application_and_scope']['narrative_source']}",
            styles["ReportNote"],
        ),
        _paragraph(report_data["application_and_scope"]["narrative"], styles["ReportBody"]),
        _paragraph(
            f"Target: {report_data['application_and_scope']['target_url']}. "
            f"Purpose: {report_data['application_and_scope']['application_purpose']}",
            styles["ReportBody"],
        ),
        _paragraph(
            f"Included operations: {len(report_data['application_and_scope']['included_operations'])}. "
            f"Excluded from active testing: {len(report_data['application_and_scope']['excluded_from_active_testing'])}. "
            + report_data["application_and_scope"]["inventory_limitation"],
            styles["ReportBody"],
        ),
        section("Methodology"),
        _paragraph(
            f"Methodology narrative source: {report_data['scope_and_methodology']['narrative_source']}",
            styles["ReportNote"],
        ),
        _paragraph(report_data["scope_and_methodology"]["narrative"], styles["ReportBody"]),
        *bullet_list(report_data["scope_and_methodology"]["methodology"]),
        _paragraph(report_data["scope_and_methodology"]["openapi_metadata"], styles["ReportNote"]),
        section("Risk Assessment"),
    ])

    severity_names = ("critical", "high", "medium", "low", "informational", "other")
    severity_headers = [
        _table_paragraph(name.title(), styles["TableHeader"])
        for name in severity_names
    ]
    severity_counts = [str(distribution[name]) for name in severity_names]
    severity_table = Table(
        [severity_headers, severity_counts],
        colWidths=[29 * mm] * len(severity_names),
        style=TableStyle([
            *[
                ("BACKGROUND", (index, 0), (index, 0), severity_colour(name))
                for index, name in enumerate(severity_names)
            ],
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#edf3f6")),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]),
    )
    story.extend([
        severity_table,
        Spacer(1, 3 * mm),
        _paragraph(
            "Severity counts and overall risk are calculated from scanner-recorded findings. "
            "CVSS scores were not calculated because no supported scoring method is recorded.",
            styles["ReportNote"],
        ),
        section("API Endpoint Inventory"),
        _paragraph("Endpoint rows below are scanner-recorded inventory and outcomes.", styles["ReportNote"]),
        subsection(f"Tested endpoints ({len(coverage['tested_endpoints'])})"),
    ])

    tested_rows = [
        [
            item["method"],
            item["path"],
            item["test_status"],
            endpoint_status_text(item),
            item["authentication_behavior"],
            endpoint_findings_text(item),
        ]
        for item in coverage["tested_endpoints"]
    ]
    if tested_rows:
        story.append(make_endpoint_table(
            ("Method", "Path", "Status", "HTTP responses", "Authentication observations", "Findings"),
            tested_rows,
            [15 * mm, 40 * mm, 22 * mm, 32 * mm, 42 * mm, 23 * mm],
        ))
    else:
        story.append(_paragraph("No endpoint was recorded as successfully tested.", styles["ReportBody"]))

    optional_probe_rows = [
        [
            item["method"],
            item["path"],
            optional_probe_summary(item["rate_limit_evidence"], "rate_limit"),
            optional_probe_summary(item["bola_evidence"], "object_authorization"),
        ]
        for item in report_data["endpoint_analysis"]
        if item["rate_limit_evidence"] or item["bola_evidence"] not in ("", "[]")
    ]
    if optional_probe_rows:
        story.extend([
            subsection("Recorded optional probe results"),
            make_endpoint_table(
                ("Method", "Path", "Rate-limit evidence", "Object-authorization evidence"),
                optional_probe_rows,
                [18 * mm, 43 * mm, 56 * mm, 61 * mm],
            ),
        ])

    story.append(subsection(f"Skipped endpoints ({len(coverage['skipped_endpoints'])})"))
    skipped_rows = [
        [
            item["method"],
            item["path"],
            item["test_status"],
            item["probe_explanation"],
        ]
        for item in coverage["skipped_endpoints"]
    ]
    if skipped_rows:
        story.append(make_endpoint_table(
            ("Method", "Path", "Recorded status", "Why it was skipped / what to do next"),
            skipped_rows,
            [18 * mm, 48 * mm, 35 * mm, 73 * mm],
        ))
    else:
        story.append(_paragraph("No operations were recorded with a skipped status.", styles["ReportBody"]))

    story.append(subsection(f"Endpoints requiring further testing ({len(coverage['requires_further_testing'])})"))
    further_rows = [
        [
            item["method"],
            item["path"],
            item["test_status"],
            item["probe_error"] or "No response recorded",
            endpoint_status_text(item),
        ]
        for item in coverage["requires_further_testing"]
    ]
    if further_rows:
        story.append(make_endpoint_table(
            ("Method", "Path", "Recorded status", "Probe detail", "HTTP responses"),
            further_rows,
            [17 * mm, 43 * mm, 34 * mm, 42 * mm, 38 * mm],
        ))
    else:
        story.append(_paragraph("No incomplete or unreachable operations were recorded.", styles["ReportBody"]))

    story.append(section("Security Findings"))
    if not report_data["findings"]:
        story.extend([
            _paragraph(
                f"Assessment source: {report_data['zero_finding_assessment_source']}",
                styles["ReportNote"],
            ),
            _paragraph(report_data["zero_finding_assessment"], styles["ReportBody"]),
            _paragraph(
                "Zero recorded findings do not prove the absence of vulnerabilities. Interpret this result "
                "within the tested endpoint inventory and documented limitations.",
                styles["ReportBody"],
            ),
        ])
    for index, finding in enumerate(report_data["findings"], 1):
        classification = (
            "CONFIRMED VULNERABILITY"
            if finding["classification"] == "confirmed_vulnerability"
            else "FINDING REQUIRES VALIDATION"
        )
        severity = finding["severity"].upper()
        finding_status = finding["status"].replace("_", " ").upper()
        finding_marker = Table(
            [[
                Paragraph(f"<b>{escape(severity)}</b>", styles["TableBody"]),
                Paragraph(f"<b>{classification}</b>", styles["TableBody"]),
                Paragraph(f"<b>Status: {escape(finding_status)}</b>", styles["TableBody"]),
            ]],
            colWidths=[34 * mm, 76 * mm, 64 * mm],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), severity_colour(finding["severity"])),
                ("TEXTCOLOR", (0, 0), (0, 0), colors.white),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#eaf3f1") if finding["classification"] == "confirmed_vulnerability" else colors.HexColor("#fff7ed")),
                ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#edf3f6")),
                ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]),
        )
        analysis = finding["analysis"] or {}
        details = finding["details"] or {}
        story.extend([
            subsection(f"{index}. {finding['title']}"),
            finding_marker,
            _paragraph(
                f"Severity: {severity} | Confidence: {finding['confidence'].upper()} | "
                f"Status: {finding_status} | Affected endpoint: {finding['endpoint']}",
                styles["ReportBody"],
            ),
            _paragraph("Scanner-recorded finding description", styles["SubsectionHeading"]),
            _paragraph(finding["description"], styles["ReportBody"]),
            _paragraph(
                f"Scanner-recorded technical explanation — {finding['technical_explanation_source']}",
                styles["SubsectionHeading"],
            ),
            _paragraph(finding["technical_explanation"], styles["ReportBody"]),
            _paragraph(
                f"Beginner-friendly explanation — {narrative_label}",
                styles["SubsectionHeading"],
            ),
            _paragraph(finding["beginner_explanation"], styles["ReportBody"]),
            _paragraph(
                f"Reproduction steps: {analysis['attack_scenario_source']}",
                styles["SubsectionHeading"],
            ),
            _paragraph(analysis.get("attack_scenario", "Not established by available evidence."), styles["ReportBody"]),
            _paragraph("Technical evidence: scanner-recorded evidence", styles["SubsectionHeading"]),
            _paragraph(finding["evidence"], styles["Evidence"]),
            _paragraph(f"Evidence references: {', '.join(analysis.get('evidence_refs', [finding['ref']]))}", styles["ReportNote"]),
            _paragraph(f"Impact: {analysis['business_impact_source']}", styles["SubsectionHeading"]),
            _paragraph(analysis.get("business_impact", details.get("impact") or "Not established by available evidence."), styles["ReportBody"]),
            _paragraph("Remediation: scanner-recorded remediation", styles["SubsectionHeading"]),
            _paragraph(details.get("remediation") or "No remediation detail was recorded.", styles["ReportBody"]),
            _paragraph(
                f"Recommendations: {analysis['recommendations_source']}",
                styles["SubsectionHeading"],
            ),
            *bullet_list(analysis.get("secure_coding_recommendations", [])),
        ])
        request_evidence = details.get("request_evidence", "")
        response_evidence = details.get("response_evidence", "")
        if request_evidence or response_evidence:
            evidence_text = f"Request: {request_evidence}\nResponse: {response_evidence}"
            pdf_evidence = evidence_text.encode("cp1252", "replace").decode("cp1252")
            story.append(Preformatted(escape(pdf_evidence), styles["Evidence"], maxLineLength=100))
        if details.get("reproduction_steps"):
            story.extend([
                _paragraph("Reproduction steps: scanner-recorded notes", styles["SubsectionHeading"]),
                _paragraph(details["reproduction_steps"], styles["ReportBody"]),
            ])

    story.append(section("Positive Security Observations"))
    if report_data["security_strengths"]:
        for strength in report_data["security_strengths"]:
            story.extend([
                subsection(strength["title"]),
                _paragraph(
                    "Observation basis: scanner-recorded evidence. "
                    f"Explanation source: {strength['explanation_source']}.",
                    styles["ReportNote"],
                ),
                _paragraph(strength["explanation"], styles["ReportBody"]),
                _paragraph(f"Evidence references: {', '.join(strength['evidence_refs'])}", styles["ReportNote"]),
                _paragraph(f"Remaining unverified: {strength['remaining_unverified']}", styles["ReportBody"]),
                _paragraph(
                    "This is a limited observation and does not establish that the endpoint or application is fully secure.",
                    styles["ReportNote"],
                ),
            ])
    else:
        story.append(_paragraph(
            "No positive security-control assertion is made without a directly recorded observation. "
            "The absence of a recorded strength does not mean that a control is absent or present.",
            styles["ReportBody"],
        ))

    story.extend([
        section("Coverage and Limitations"),
        _paragraph(f"Coverage narrative source: {coverage['analysis_source']}", styles["ReportNote"]),
        _paragraph(coverage["analysis"], styles["ReportBody"]),
        *bullet_list(coverage["limitations"]),
        section("Prioritized Recommendations"),
    ])
    priority_titles = (
        ("immediate", "Immediate — confirmed or high-priority findings"),
        ("short_term", "Short term — medium-priority findings"),
        ("planned", "Planned — lower or unclassified findings"),
        ("testing", "Further testing — coverage gaps"),
    )
    for priority, title in priority_titles:
        story.append(subsection(title))
        matching = [
            item for item in report_data["recommendations"]
            if item["priority"] == priority
        ]
        if not matching:
            story.append(_paragraph("No evidence-backed recommendation is recorded for this priority.", styles["ReportBody"]))
            continue
        for item in matching:
            basis = (
                "Confirmed vulnerability"
                if item["basis"] == "confirmed_vulnerability"
                else "Finding requires validation"
                if item["basis"] == "finding_requires_validation"
                else "Coverage gap; not a vulnerability finding"
            )
            story.extend([
                _paragraph(f"{basis}: {item['title']}", styles["ReportBody"]),
                _paragraph(
                    f"Endpoint: {item['endpoint']} | Severity: {item['severity'] or 'Not applicable'}",
                    styles["ReportNote"],
                ),
                _paragraph(item["recommendation"], styles["ReportBody"]),
            ])

    roadmap = report_data["remediation_roadmap"]
    story.extend([
        section("Evidence-Based Remediation Roadmap"),
        _paragraph(f"Narrative source: {roadmap['narrative_source']}", styles["ReportNote"]),
        subsection("Immediate actions"),
        *bullet_list(roadmap["immediate"]),
        subsection("Short-term improvements"),
        *bullet_list(roadmap["short_term"]),
        subsection("Long-term improvements"),
        *bullet_list(roadmap["long_term"]),
        section("Final Conclusion"),
        _paragraph(f"Conclusion source: {report_data['conclusion_source']}", styles["ReportNote"]),
        _paragraph(report_data["conclusion"], styles["ReportBody"]),
        _paragraph(
            f"Report narrative status: {report_data['ai_generation']['status']}. "
            + (report_data["ai_generation"]["detail"] or narrative_label),
            styles["ReportNote"],
        ),
    ])
    document.multiBuild(story)
    return output.getvalue()

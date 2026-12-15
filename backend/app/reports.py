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
    KeepTogether,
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
    AIReportAssessment,
    ReportGeneration,
    ScanEvidence,
    build_scan_evidence,
    deterministic_report_assessment,
)
from app.models import SecurityScan

RISK_DESCRIPTIONS = {
    "critical": "Critical risk: immediate review is warranted; exploitation may cause severe compromise or broad data exposure.",
    "high": "High risk: prioritize remediation because exploitation could expose protected data or bypass key controls.",
    "medium": "Medium risk: investigate and remediate in the normal security workflow; impact depends on deployment context.",
    "low": "Low risk: address as defense-in-depth or operational hardening when appropriate.",
}
OWASP_REFERENCES = {
    "authentication": "OWASP API Security Top 10 2023 — API2: Broken Authentication",
    "bola": "OWASP API Security Top 10 2023 — API1: Broken Object Level Authorization",
    "rate_limiting": "OWASP API Security Top 10 2023 — API4: Unrestricted Resource Consumption",
}
CONFIDENTIALITY = "Confidential — Authorized recipients only"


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
        result.append({
            "ref": operation.ref,
            "method": operation.method,
            "path": operation.path,
            "test_status": operation.status,
            "response": {
                "anonymous": operation.anonymous_status,
                "authenticated": operation.authenticated_status,
                "alternate": operation.alternate_status,
            },
            "authentication_behavior": _auth_behavior(operation),
            "security_observations": operation.probe_error or "",
            "related_findings": _finding_refs_by_endpoint(evidence, ref),
            "evidence_refs": [operation.ref],
        })
    return result


def _severity_distribution(evidence: ScanEvidence) -> dict[str, int]:
    return {
        "critical": sum(item.severity.lower() == "critical" for item in evidence.findings),
        "high": sum(item.severity.lower() == "high" for item in evidence.findings),
        "medium": sum(item.severity.lower() == "medium" for item in evidence.findings),
        "low": sum(item.severity.lower() == "low" for item in evidence.findings),
        "informational": sum(item.severity.lower() in {"info", "informational"} for item in evidence.findings),
    }


def _overall_risk(distribution: dict[str, int]) -> str:
    return next(
        (severity for severity in ("critical", "high", "medium", "low") if distribution[severity]),
        "none",
    )


def _owasp_reference(category: str) -> str | None:
    return OWASP_REFERENCES.get(category.lower())


def create_scan_json(
    scan: SecurityScan,
    scan_number: int | None = None,
    generation: ReportGeneration | None = None,
) -> dict[str, Any]:
    evidence, generation = _report_generation(scan, scan_number, generation)
    assessment = generation.assessment
    findings = []
    source_findings = list(scan.results or [])
    for index, finding in enumerate(evidence.findings):
        source_finding = source_findings[index]
        analysis = next(
            (item for item in assessment.finding_analyses if item.finding_ref == finding.ref),
            None,
        )
        findings.append({
            "id": source_finding.id,
            "ref": finding.ref,
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
            "endpoint": finding.endpoint,
            "description": finding.description,
            "evidence": finding.evidence,
            "cvss_score": None,
            "cvss_note": "CVSS was not calculated; no supported scoring method is recorded in this scan.",
            "owasp_reference": _owasp_reference(finding.category),
            "analysis": {
                "simple_explanation": analysis.simple_explanation,
                "attack_scenario": analysis.attack_scenario,
                "business_impact": analysis.business_impact,
                "secure_coding_recommendations": analysis.secure_coding_recommendations,
                "evidence_refs": analysis.evidence_refs,
            } if analysis else None,
            "details": {
                "impact": source_finding.details.impact,
                "remediation": source_finding.details.remediation,
                "reproduction_steps": source_finding.details.reproduction_steps,
                "request_evidence": source_finding.details.request_evidence,
                "response_evidence": source_finding.details.response_evidence,
            } if source_finding.details else None,
        })

    distribution = _severity_distribution(evidence)
    overall_risk = _overall_risk(distribution)
    generation_time = datetime.now(timezone.utc).isoformat()
    skipped_statuses = sorted({item.status for item in evidence.operations if item.status.startswith("skipped_")})
    return {
        "report_version": 2,
        "report": {
            "title": "API Security Assessment Report",
            "generated_at": generation_time,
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
        },
        "application_overview": assessment.application_overview,
        "scope_and_methodology": {
            "narrative": assessment.scope_methodology,
            "target_url": evidence.target_url,
            "openapi_metadata": "Not retained with the scan record.",
            "http_methods_discovered": sorted({item.method for item in evidence.operations}),
            "discovered_operations": evidence.discovered_operations,
            "tested_operations": evidence.tested_operations,
            "skipped_operations": evidence.skipped_operations,
            "skipped_statuses": skipped_statuses,
            "unreachable_operations": evidence.unreachable_operations,
            "credentialed_operations": sum(
                item.authenticated_probe_status == "completed" for item in evidence.operations
            ),
            "active_probe_scope": "Bounded read-only GET requests; non-GET operations were not actively probed.",
        },
        "coverage": {
            "analysis": assessment.coverage_analysis,
            "discovered_operations": evidence.discovered_operations,
            "tested_operations": evidence.tested_operations,
            "skipped_operations": evidence.skipped_operations,
            "unreachable_operations": evidence.unreachable_operations,
            "limitations": [
                f"Skipped operations: {', '.join(skipped_statuses)}." if skipped_statuses else "No operations were marked skipped.",
                "Non-GET operations were inventoried but not actively probed.",
                "Responses and authentication behavior apply only to the recorded requests and supplied credentials.",
                "The imported OpenAPI title, version, security scheme definitions, and full specification are not retained.",
            ],
        },
        "endpoint_analysis": _endpoint_analysis(evidence),
        "findings": findings,
        "security_strengths": [
            item.model_dump()
            for item in assessment.security_strengths
        ],
        "zero_finding_assessment": assessment.zero_finding_assessment,
        "risk_assessment": {
            "overall_risk": overall_risk,
            "severity_distribution": distribution,
            "cvss_scores_calculated": False,
            "coverage_analysis": assessment.coverage_analysis,
        },
        "remediation_roadmap": {
            "immediate": assessment.immediate_actions,
            "short_term": assessment.short_term_actions,
            "long_term": assessment.long_term_actions,
        },
        "conclusion": assessment.conclusion,
        "ai_generation": {
            "status": generation.status,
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
                "anonymous_status": endpoint.anonymous_status,
                "authenticated_status": endpoint.authenticated_status,
                "authenticated_probe_status": endpoint.authenticated_probe_status,
                "alternate_status": endpoint.alternate_status,
                "rate_limit_evidence": endpoint.rate_limit_evidence,
                "bola_evidence": endpoint.bola_evidence,
            }
            for endpoint in evidence.operations
        ],
    }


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
    evidence, generation = _report_generation(scan, scan_number, generation)
    assessment = generation.assessment
    report_data = create_scan_json(scan, scan_number, generation)
    findings_by_ref = {
        item.finding_ref: item for item in assessment.finding_analyses
    }
    source_findings = list(scan.results or [])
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
        fontSize=6.5,
        leading=8,
        textColor=colors.HexColor("#243746"),
    ))
    styles.add(ParagraphStyle(
        name="TableHeader",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=7,
        leading=8,
        textColor=colors.white,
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

    scan_display_number = report_data["scan"]["scan_number"]
    generated_at = report_data["report"]["generated_at"]
    distribution = report_data["risk_assessment"]["severity_distribution"]
    overall_risk = report_data["risk_assessment"]["overall_risk"]
    story = [
        Spacer(1, 23 * mm),
        Paragraph("AuthShield", styles["Brand"]),
        Paragraph("API SECURITY<br/>ASSESSMENT REPORT", styles["CoverTitle"]),
        _paragraph(CONFIDENTIALITY, styles["ReportBody"]),
        Spacer(1, 12 * mm),
        Table(
            [
                [_table_paragraph("Assessment target", styles["CoverMetadata"]), _table_paragraph(evidence.target_url, styles["CoverMetadata"])],
                [_table_paragraph("Scan number", styles["CoverMetadata"]), _table_paragraph(f"Scan #{scan_display_number}", styles["CoverMetadata"])],
                [_table_paragraph("Assessment date", styles["CoverMetadata"]), _table_paragraph(evidence.started_at, styles["CoverMetadata"])],
                [_table_paragraph("Report generated", styles["CoverMetadata"]), _table_paragraph(generated_at, styles["CoverMetadata"])],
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
        Spacer(1, 12 * mm),
        _paragraph(
            "This report describes observations from the recorded assessment only. It is not a certification "
            "that the application is secure.",
            styles["ReportBody"],
        ),
        PageBreak(),
        Paragraph("Table of Contents", styles["FrontMatterHeading"]),
    ]
    toc = TableOfContents()
    toc.levelStyles = [styles["TOCLevel1"], styles["TOCLevel2"]]
    toc.dotsMinLevel = 0
    story.extend([toc, PageBreak()])

    def section(title: str) -> Paragraph:
        return Paragraph(escape(title), styles["SectionHeading"])

    def subsection(title: str) -> Paragraph:
        return Paragraph(escape(title), styles["SubsectionHeading"])

    def bullet_list(items: list[str]) -> list[Paragraph]:
        if not items:
            return [_paragraph("No evidence-backed actions were generated for this priority.", styles["ReportBody"])]
        return [_paragraph(f"• {item}", styles["ReportBody"]) for item in items]

    story.extend([
        section("Executive Summary"),
        _paragraph(assessment.executive_summary, styles["ReportBody"]),
        _paragraph(
            f"Overall risk: {overall_risk.upper()}. "
            + RISK_DESCRIPTIONS.get(overall_risk, "No vulnerability findings were recorded."),
            styles["ReportBody"],
        ),
        _paragraph(
            f"Operations discovered: {evidence.discovered_operations}; tested: {evidence.tested_operations}; "
            f"skipped: {evidence.skipped_operations}; unreachable: {evidence.unreachable_operations}; "
            f"findings: {evidence.findings_count}.",
            styles["ReportBody"],
        ),
        section("Application Overview"),
        _paragraph(assessment.application_overview, styles["ReportBody"]),
        section("Assessment Scope and Methodology"),
        _paragraph(assessment.scope_methodology, styles["ReportBody"]),
        _paragraph(
            "The original OpenAPI document, its title/version, and complete security-scheme definitions are not retained "
            "with the scan record. Only the imported operation inventory and observed scan results are available here.",
            styles["ReportBody"],
        ),
        section("Risk Assessment"),
        Table(
            [
                [_table_paragraph("Critical", styles["TableHeader"]), _table_paragraph("High", styles["TableHeader"]),
                 _table_paragraph("Medium", styles["TableHeader"]), _table_paragraph("Low", styles["TableHeader"]),
                 _table_paragraph("Informational", styles["TableHeader"])],
                [str(distribution[name]) for name in ("critical", "high", "medium", "low", "informational")],
            ],
            colWidths=[31 * mm, 31 * mm, 31 * mm, 31 * mm, 31 * mm],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142b3b")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#edf3f6")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]),
        ),
        Spacer(1, 3 * mm),
        _paragraph("CVSS scores were not calculated because no supported scoring method is recorded in scan data.", styles["ReportBody"]),
        section("API Endpoint Analysis"),
    ])

    endpoint_rows = [[
        _table_paragraph(value, styles["TableHeader"])
        for value in ("Method", "Path", "Test status", "HTTP response", "Authentication behavior", "Related findings")
    ]]
    for operation in evidence.operations:
        endpoint_rows.append([
            _table_paragraph(operation.method, styles["TableBody"]),
            _table_paragraph(operation.path, styles["TableBody"]),
            _table_paragraph(operation.status, styles["TableBody"]),
            _table_paragraph(
                f"Anon: {operation.anonymous_status if operation.anonymous_status is not None else '—'}; "
                f"Auth: {operation.authenticated_status if operation.authenticated_status is not None else '—'}",
                styles["TableBody"],
            ),
            _table_paragraph(_auth_behavior(operation), styles["TableBody"]),
            _table_paragraph(
                ", ".join(_finding_refs_by_endpoint(evidence, f"{operation.method} {operation.path}")) or "None recorded",
                styles["TableBody"],
            ),
        ])
    if len(endpoint_rows) == 1:
        endpoint_rows.append([_table_paragraph("No endpoint inventory was recorded.", styles["TableBody"])] + [""] * 5)
    story.extend([
        Table(
            endpoint_rows,
            colWidths=[15 * mm, 43 * mm, 25 * mm, 28 * mm, 39 * mm, 24 * mm],
            repeatRows=1,
            splitByRow=1,
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142b3b")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f8")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]),
        ),
        section("Detailed Vulnerability Analysis"),
    ])

    if not evidence.findings:
        story.append(_paragraph(assessment.zero_finding_assessment, styles["ReportBody"]))
    for index, finding in enumerate(evidence.findings, 1):
        source_finding = source_findings[index - 1]
        source_details = source_finding.details
        analysis = findings_by_ref.get(finding.ref)
        story.extend([
            subsection(f"{index}. {finding.title}"),
            _paragraph(
                f"Severity: {finding.severity.upper()} | Confidence: {finding.confidence.upper()} | "
                f"Status: {finding.status} | Affected endpoint: {finding.endpoint}",
                styles["ReportBody"],
            ),
            _paragraph(f"Technical description: {finding.description}", styles["ReportBody"]),
            _paragraph(f"Simple explanation: {analysis.simple_explanation if analysis else finding.description}", styles["ReportBody"]),
            _paragraph(f"Attack scenario: {analysis.attack_scenario if analysis else 'Not established by available evidence.'}", styles["ReportBody"]),
            _paragraph(f"Business impact: {analysis.business_impact if analysis else finding.impact}", styles["ReportBody"]),
            _paragraph(f"Technical evidence: {finding.evidence}", styles["ReportBody"]),
            _paragraph(
                "CVSS: Not calculated. OWASP reference: "
                + (_owasp_reference(finding.category) or "No direct mapping assigned from category alone."),
                styles["ReportBody"],
            ),
            _paragraph(
                "Secure coding recommendations: "
                + "; ".join(analysis.secure_coding_recommendations if analysis else [finding.remediation or "Review manually."]),
                styles["ReportBody"],
            ),
            _paragraph(f"Evidence references: {', '.join(analysis.evidence_refs if analysis else [finding.ref])}", styles["ReportBody"]),
        ])
        if source_details and (source_details.request_evidence or source_details.response_evidence):
            evidence_text = (
                f"Request: {source_details.request_evidence}\n"
                f"Response: {source_details.response_evidence}"
            )
            pdf_evidence = evidence_text.encode("cp1252", "replace").decode("cp1252")
            story.append(Preformatted(escape(pdf_evidence), styles["Evidence"], maxLineLength=100))
        if finding.impact or finding.remediation or finding.reproduction_steps:
            story.append(KeepTogether([
                _paragraph(f"Impact: {finding.impact}", styles["ReportBody"]),
                _paragraph(f"Remediation: {finding.remediation}", styles["ReportBody"]),
                _paragraph(f"Reproduction steps: {finding.reproduction_steps}", styles["ReportBody"]),
            ]))

    story.append(section("Observed Security Strengths"))
    if assessment.security_strengths:
        for strength in assessment.security_strengths:
            story.extend([
                subsection(strength.title),
                _paragraph(strength.explanation, styles["ReportBody"]),
                _paragraph(f"Evidence references: {', '.join(strength.evidence_refs)}", styles["ReportBody"]),
                _paragraph(f"Remaining unverified: {strength.remaining_unverified}", styles["ReportBody"]),
            ])
    else:
        story.append(_paragraph(
            "No positive security-control assertion is made without a directly recorded observation. "
            "The absence of a recorded strength does not mean that a control is absent or present.",
            styles["ReportBody"],
        ))

    story.extend([
        section("Coverage and Limitations"),
        _paragraph(assessment.coverage_analysis, styles["ReportBody"]),
        _paragraph(
            "Tested operations were limited to bounded GET probes. Non-GET, unreachable, skipped, and credential-dependent "
            "checks must not be interpreted as successful tests.",
            styles["ReportBody"],
        ),
        section("Remediation Roadmap"),
        subsection("Immediate actions"),
        *bullet_list(assessment.immediate_actions),
        subsection("Short-term improvements"),
        *bullet_list(assessment.short_term_actions),
        subsection("Long-term improvements"),
        *bullet_list(assessment.long_term_actions),
        section("Final Conclusion"),
        _paragraph(assessment.conclusion, styles["ReportBody"]),
        _paragraph(
            f"AI narrative status: {generation.status}. "
            + (generation.detail or "Narrative generated by the configured local Ollama model."),
            styles["ReportBody"],
        ),
    ])
    document.multiBuild(story)
    return output.getvalue()

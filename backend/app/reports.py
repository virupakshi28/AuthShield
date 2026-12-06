from html import escape
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models import SecurityScan

RISK_DESCRIPTIONS = {
    "critical": "Critical risk: immediate review is warranted; exploitation may cause severe compromise or broad data exposure.",
    "high": "High risk: prioritize remediation because exploitation could expose protected data or bypass key controls.",
    "medium": "Medium risk: investigate and remediate in the normal security workflow; impact depends on deployment context.",
    "low": "Low risk: address as defense-in-depth or operational hardening when appropriate.",
}


def create_scan_json(scan: SecurityScan) -> dict[str, Any]:
    findings = []
    for finding in scan.results:
        details = finding.details
        findings.append({
            "id": finding.id,
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
            "endpoint": finding.endpoint,
            "description": finding.description,
            "evidence": finding.evidence,
            "details": {
                "impact": details.impact,
                "remediation": details.remediation,
                "reproduction_steps": details.reproduction_steps,
                "request_evidence": details.request_evidence,
                "response_evidence": details.response_evidence,
            } if details else None,
        })
    severity_distribution = {
        severity: sum(item["severity"].lower() == severity for item in findings)
        for severity in ("critical", "high", "medium", "low")
    }
    overall_risk = next((name for name, count in severity_distribution.items() if count), "none")
    return {
        "report_version": 1,
        "scan": {
            "id": scan.id,
            "target_url": scan.target_url,
            "status": scan.status,
            "started_at": scan.started_at.isoformat(),
            "findings_count": len(findings),
        },
        "executive_summary": {
            "total_findings": len(findings),
            "severity_distribution": severity_distribution,
            "overall_risk": overall_risk,
            "risk_description": RISK_DESCRIPTIONS.get(overall_risk, "No findings were recorded for this scan."),
        },
        "findings": findings,
        "endpoints": [
            {
                "method": endpoint.method,
                "path": endpoint.path,
                "operation_id": endpoint.operation_id,
                "probe_status": endpoint.probe_status,
                "anonymous_status": endpoint.anonymous_status,
                "authenticated_status": endpoint.authenticated_status,
                "alternate_status": endpoint.alternate_status,
                "rate_limit_evidence": endpoint.rate_limit_evidence,
                "bola_evidence": endpoint.bola_evidence,
            }
            for endpoint in scan.endpoints
        ],
    }


def _paragraph(value: str, style: ParagraphStyle) -> Paragraph:
    pdf_compatible = (value or "Not provided").encode("cp1252", "replace").decode("cp1252")
    safe = escape(pdf_compatible).replace("\n", "<br/>")
    return Paragraph(safe, style)


def create_scan_pdf(scan: SecurityScan) -> bytes:
    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=17 * mm,
        bottomMargin=17 * mm,
        title=f"AuthShield scan report {scan.id}",
        author="AuthShield",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        textColor=colors.HexColor("#475569"),
        fontSize=9,
        leading=13,
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle",
        parent=styles["Heading2"],
        fontSize=12,
        leading=15,
        spaceBefore=5,
        spaceAfter=5,
        textColor=colors.HexColor("#142b3b"),
    ))
    styles.add(ParagraphStyle(
        name="ReportBody",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        spaceAfter=5,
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

    findings = list(scan.results)
    severity_counts = {
        severity: sum(finding.severity.lower() == severity for finding in findings)
        for severity in ("critical", "high", "medium", "low")
    }
    overall_risk = next((name for name, count in severity_counts.items() if count), "none")
    risk_description = RISK_DESCRIPTIONS.get(overall_risk, "No findings were recorded for this scan.")
    story = [
        Paragraph("AuthShield Security Scan Report", styles["Title"]),
        _paragraph(
            f"Scan #{scan.id} · {scan.started_at.isoformat()} · Status: {scan.status}",
            styles["ReportSubtitle"],
        ),
        Spacer(1, 5 * mm),
        Paragraph("Executive summary", styles["Heading1"]),
        _paragraph(
            f"The scan recorded {len(findings)} finding(s) across {len(scan.endpoints)} discovered operation(s). "
            f"Overall risk: {overall_risk.upper()}. {risk_description}",
            styles["ReportBody"],
        ),
        Paragraph("Scan metadata", styles["Heading2"]),
        _paragraph(f"Target: {scan.target_url}", styles["ReportBody"]),
        _paragraph(f"Scan status: {scan.status}", styles["ReportBody"]),
        _paragraph(f"Findings: {len(findings)}", styles["ReportBody"]),
    ]
    summary = Table(
        [["Critical", "High", "Medium", "Low"], [str(severity_counts[name]) for name in ("critical", "high", "medium", "low")]],
        colWidths=[40 * mm] * 4,
    )
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142b3b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#edf3f6")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([summary, Spacer(1, 6 * mm), Paragraph("Vulnerability findings", styles["Heading1"])])

    if not findings:
        story.append(_paragraph("No vulnerabilities were recorded for this scan.", styles["ReportBody"]))
    for index, finding in enumerate(findings, 1):
        details = finding.details
        story.append(KeepTogether([
            _paragraph(f"{index}. {finding.title}", styles["FindingTitle"]),
            _paragraph(
                f"Severity: {finding.severity.upper()} · Confidence: {finding.confidence.upper()} · Status: {finding.status}",
                styles["ReportBody"],
            ),
            _paragraph(
                RISK_DESCRIPTIONS.get(finding.severity.lower(), "Risk level is not classified."),
                styles["ReportBody"],
            ),
            _paragraph(f"Affected endpoint: {finding.endpoint}", styles["ReportBody"]),
            _paragraph(f"Description: {finding.description}", styles["ReportBody"]),
            _paragraph(f"Technical evidence: {finding.evidence}", styles["ReportBody"]),
            _paragraph(f"Reproduction steps: {details.reproduction_steps if details else 'Not provided'}", styles["ReportBody"]),
            _paragraph(f"Impact: {details.impact if details else 'Not provided'}", styles["ReportBody"]),
            _paragraph(f"Remediation: {details.remediation if details else 'Not provided'}", styles["ReportBody"]),
        ]))
        if details and (details.request_evidence or details.response_evidence):
            evidence_text = f"Request: {details.request_evidence}\nResponse: {details.response_evidence}"
            pdf_evidence = evidence_text.encode("cp1252", "replace").decode("cp1252")
            story.append(Preformatted(escape(pdf_evidence), styles["Evidence"], maxLineLength=100))
        story.append(Spacer(1, 3 * mm))

    document.build(story)
    return output.getvalue()

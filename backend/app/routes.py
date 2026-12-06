import re
import json
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db import get_db
from app.models import APIEndpoint, AuditLog, DiscoveredEndpoint, FindingDetails, LabResource, ScanAuthorization, ScanFinding, SecurityScan, User
from app.reports import create_scan_json, create_scan_pdf
from app.sql_lab import search as search_sql_lab
from app.scanner.engine import run_openapi_scan
from app.scanner.openapi import parse_openapi
from app.scanner.safety import validate_loopback_target
from app.schemas import EndpointResponse, LoginRequest, OpenAPIScanRequest, RegisterRequest, ResourceCreate, ResourceResponse, ScanRequest, ScanResponse, SQLLabSearchResponse, TokenResponse, UserResponse
from app.security import create_access_token, get_current_user, hash_password, require_roles, verify_password

router = APIRouter(prefix="/api")


def require_lab_enabled() -> None:
    if not settings.enable_vulnerable_labs:
        raise HTTPException(status_code=404, detail="Not found")


def require_sql_lab_enabled() -> None:
    if not settings.enable_sql_injection_lab:
        raise HTTPException(status_code=404, detail="Not found")


def audit(db: Session, event_type: str, detail: str = "", actor_id: int | None = None) -> None:
    db.add(AuditLog(event_type=event_type, detail=detail[:500], actor_id=actor_id))


def redact_authorization_note(note: str) -> str:
    note = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [REDACTED]", note)
    return re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED]", note)[:500]


@router.post("/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserResponse:
    email = payload.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="Email is already registered")
    user = User(email=email, password_hash=hash_password(payload.password))
    db.add(user)
    db.flush()
    audit(db, "user.registered", actor_id=user.id)
    db.commit()
    db.refresh(user)
    return user


@router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if user is None or not verify_password(payload.password, user.password_hash):
        audit(db, "auth.login_failed", "Credentials rejected")
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")
    audit(db, "auth.login_succeeded", actor_id=user.id)
    db.commit()
    return TokenResponse(access_token=create_access_token(user))


@router.get("/auth/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)) -> UserResponse:
    return user


@router.post("/lab/resources", response_model=ResourceResponse, status_code=201)
def create_resource(
    payload: ResourceCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ResourceResponse:
    resource = LabResource(owner_id=user.id, name=payload.name, secret_note=payload.secret_note)
    db.add(resource)
    audit(db, "lab.resource_created", actor_id=user.id)
    db.commit()
    db.refresh(resource)
    return resource


@router.get("/lab/vulnerable/resources/{resource_id}", response_model=ResourceResponse)
def vulnerable_resource(
    resource_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _lab_enabled: None = Depends(require_lab_enabled),
) -> ResourceResponse:
    resource = db.get(LabResource, resource_id)
    if resource is None:
        raise HTTPException(status_code=404, detail="Resource not found")
    audit(db, "lab.vulnerable_cross_user_access", f"resource_id={resource_id}", user.id)
    db.commit()
    return resource


@router.get("/lab/secure/resources/{resource_id}", response_model=ResourceResponse)
def secure_resource(
    resource_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ResourceResponse:
    resource = db.scalar(select(LabResource).where(LabResource.id == resource_id, LabResource.owner_id == user.id))
    if resource is None:
        audit(db, "authz.resource_denied", f"resource_id={resource_id}", user.id)
        db.commit()
        raise HTTPException(status_code=404, detail="Resource not found")
    return resource


@router.get("/lab/sql/vulnerable/search", response_model=SQLLabSearchResponse)
def vulnerable_sql_search(
    name: str = Query(min_length=1, max_length=100),
    _user: User = Depends(get_current_user),
    _lab_enabled: None = Depends(require_sql_lab_enabled),
) -> SQLLabSearchResponse:
    rows = search_sql_lab(name, vulnerable=True)
    return {"records": rows, "query_mode": "string-concatenated SQL (isolated synthetic table)", "vulnerable": True}


@router.get("/lab/sql/secure/search", response_model=SQLLabSearchResponse)
def secure_sql_search(
    name: str = Query(min_length=1, max_length=100),
    _user: User = Depends(get_current_user),
    _lab_enabled: None = Depends(require_sql_lab_enabled),
) -> SQLLabSearchResponse:
    rows = search_sql_lab(name, vulnerable=False)
    return {"records": rows, "query_mode": "parameterized SQL", "vulnerable": False}


@router.get("/rate-limit/config")
def rate_limit_configuration(_user: User = Depends(get_current_user)):
    return {
        "global": {
            "limit": settings.rate_limit_global_limit,
            "window_seconds": settings.rate_limit_window_seconds,
        },
        "endpoints": settings.rate_limit_rules,
    }


@router.get("/rate-limit/probe")
def rate_limit_probe(_user: User = Depends(get_current_user)):
    return {"status": "request accepted"}


@router.post("/scans", response_model=ScanResponse, status_code=201)
async def run_scan(payload: ScanRequest, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "moderator"))):
    safe_target_url = validate_loopback_target(payload.target_url)
    parsed = urlparse(safe_target_url)

    findings: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(
            timeout=settings.scanner_timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            async with client.stream("GET", safe_target_url) as response:
                status_code = response.status_code
                response_headers = {key.lower(): value for key, value in response.headers.items()}
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Local scan target could not be reached: {type(exc).__name__}")

    header_checks = {
        "X-Content-Type-Options": (
            "Missing X-Content-Type-Options header",
            "low",
            "Set X-Content-Type-Options: nosniff on API responses.",
        ),
        "X-Frame-Options": (
            "Missing X-Frame-Options header",
            "low",
            "Set X-Frame-Options: DENY or SAMEORIGIN where framing is required.",
        ),
        "Content-Security-Policy": (
            "Missing Content-Security-Policy header",
            "medium",
            "Define a restrictive Content-Security-Policy appropriate to the API.",
        ),
    }
    for header, (title, severity, remediation) in header_checks.items():
        if header.lower() not in response_headers:
            findings.append({
                "title": title, "category": "security_headers", "severity": severity,
                "endpoint": parsed.path or "/", "description": f"The response does not include {header}.",
                "evidence": f"HTTP {status_code}; {header} absent", "status": "confirmed",
                "confidence": "high",
                "details": {
                    "impact": "Missing browser security headers can increase exposure to content-type sniffing, framing, or content-injection risks in browser contexts.",
                    "remediation": remediation,
                    "reproduction_steps": f"Send a read-only GET request to {safe_target_url} and inspect the response for {header}.",
                    "request_evidence": json.dumps({
                        "method": "GET",
                        "target": safe_target_url,
                        "headers": {"Authorization": "[REDACTED]"},
                        "body_sent": False,
                    }),
                    "response_evidence": json.dumps({
                        "status": status_code,
                        "header": header,
                        "present": False,
                        "body_saved": False,
                    }),
                },
            })

    scan = SecurityScan(target_url=safe_target_url, findings_count=len(findings))
    scan.results = [
        ScanFinding(
            title=finding["title"],
            category=finding["category"],
            severity=finding["severity"],
            confidence=finding["confidence"],
            endpoint=finding["endpoint"],
            description=finding["description"],
            evidence=finding["evidence"],
            status=finding["status"],
            details=FindingDetails(**finding["details"]),
        )
        for finding in findings
    ]
    db.add(scan)
    db.flush()
    audit(db, "scan.completed", f"scan_id={scan.id or 'new'}; findings={len(findings)}", user.id)
    db.commit()
    db.refresh(scan)
    return scan


@router.post("/scans/openapi", response_model=ScanResponse, status_code=201)
async def run_openapi_security_scan(
    payload: OpenAPIScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "moderator")),
):
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Explicit target authorization is required")
    try:
        operations = parse_openapi(payload.openapi_spec)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    safe_base_url = validate_loopback_target(payload.target_url)
    operations_by_path = {(operation.method, operation.path): operation for operation in operations}
    for case in payload.bola_cases:
        operation = operations_by_path.get(("GET", case.operation_path))
        if operation is None or not operation.security_required:
            raise HTTPException(status_code=422, detail="Each BOLA case must refer to a security-protected GET operation")
        if operation.concrete_path(case.path_parameters) is None:
            raise HTTPException(status_code=422, detail="Each BOLA case must provide concrete values for all path parameters")
    if payload.rate_limit_operation:
        operation = operations_by_path.get(("GET", payload.rate_limit_operation))
        if operation is None or operation.path_parameters:
            raise HTTPException(status_code=422, detail="Rate-limit verification requires a static GET operation from the imported specification")

    result = await run_openapi_scan(
        base_url=safe_base_url,
        operations=operations,
        timeout=settings.scanner_timeout_seconds,
        bearer_token=payload.bearer_token.get_secret_value() if payload.bearer_token else None,
        alternate_bearer_token=payload.alternate_bearer_token.get_secret_value() if payload.alternate_bearer_token else None,
        bola_cases=[case.model_dump() | {
            "owner_token": case.owner_token.get_secret_value(),
            "other_token": case.other_token.get_secret_value(),
        } for case in payload.bola_cases],
        rate_limit_operation=payload.rate_limit_operation,
    )
    scan_status = "completed_with_errors" if any(
        endpoint["probe_status"] in {"unreachable", "rate_limit_probe_incomplete"}
        for endpoint in result.endpoints
    ) else "completed"
    scan = SecurityScan(target_url=safe_base_url, status=scan_status, findings_count=len(result.findings))
    scan.endpoints = [DiscoveredEndpoint(**endpoint) for endpoint in result.endpoints]
    scan.results = [
        ScanFinding(
            title=finding["title"],
            category=finding["category"],
            severity=finding["severity"],
            confidence=finding["confidence"],
            endpoint=finding["endpoint"],
            description=finding["description"],
            evidence=finding["evidence"],
            status=finding["status"],
            details=FindingDetails(**finding["details"]),
        )
        for finding in result.findings
    ]
    scan.authorization = ScanAuthorization(
        actor_id=user.id,
        confirmation_note=redact_authorization_note(payload.authorization_note),
    )
    db.add(scan)
    db.flush()
    audit(
        db,
        "scan.openapi_completed",
        f"scan_id={scan.id}; endpoints={len(result.endpoints)}; findings={len(result.findings)}",
        user.id,
    )
    db.commit()
    db.refresh(scan)
    return scan


@router.get("/scans", response_model=list[ScanResponse])
def list_scans(db: Session = Depends(get_db), _user: User = Depends(require_roles("admin", "moderator"))):
    return list(db.scalars(select(SecurityScan).order_by(SecurityScan.started_at.desc()).limit(50)).all())


@router.get("/scans/{scan_id}/report.pdf")
def download_scan_report(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "moderator")),
):
    scan = db.get(SecurityScan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    report = create_scan_pdf(scan)
    return Response(
        content=report,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="authshield-scan-{scan.id}.pdf"'},
    )


@router.get("/scans/{scan_id}/report.json")
def download_scan_json_report(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "moderator")),
):
    scan = db.get(SecurityScan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    report = json.dumps(create_scan_json(scan), ensure_ascii=False, indent=2)
    return Response(
        content=report,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="authshield-scan-{scan.id}.json"'},
    )


@router.get("/endpoints", response_model=list[EndpointResponse])
def list_endpoints(db: Session = Depends(get_db), _user: User = Depends(require_roles("admin", "moderator"))):
    return list(db.scalars(select(APIEndpoint).order_by(APIEndpoint.path, APIEndpoint.method)).all())


@router.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db), _user: User = Depends(require_roles("admin", "moderator"))):
    severity_counts = dict(db.execute(select(ScanFinding.severity, func.count()).group_by(ScanFinding.severity)).all())
    return {
        "endpoints": db.scalar(select(func.count()).select_from(APIEndpoint)) or 0,
        "scans": db.scalar(select(func.count()).select_from(SecurityScan)) or 0,
        "findings": db.scalar(select(func.count()).select_from(ScanFinding)) or 0,
        "severity": {name: severity_counts.get(name, 0) for name in ("critical", "high", "medium", "low")},
        "recent_events": [
            {"event_type": row.event_type, "detail": row.detail, "created_at": row.created_at.isoformat()}
            for row in db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(8)).all()
        ],
    }

import re
import json
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.ai_service import (
    AIProviderError,
    AIServiceDisabled,
    AIServiceError,
    ASSISTANT_SYSTEM_PROMPTS,
    GroundedAIResponse,
    build_scan_evidence,
    configured_ai_provider,
    generate_report_assessment,
)
from app.db import get_db
from app.models import APIEndpoint, AuditLog, DiscoveredEndpoint, FindingDetails, LabResource, ScanAuthorization, ScanFinding, SecurityScan, User
from app.reports import create_scan_json, create_scan_pdf
from app.sql_lab import search as search_sql_lab
from app.scanner.engine import run_openapi_scan
from app.scanner.openapi import parse_openapi
from app.scanner.safety import validate_loopback_target_async
from app.schemas import AdminUserResponse, AdminUserUpdate, AssistantRequest, AuditLogResponse, EndpointResponse, LoginRequest, OpenAPIScanRequest, RegisterRequest, ResourceCreate, ResourceResponse, ScanRequest, ScanResponse, SQLLabSearchResponse, TokenResponse, UserResponse
from app.security import create_access_token, get_current_user, hash_password, require_roles, verify_password

RATE_LIMITED_RESPONSE = {
    429: {
        "description": "The per-client or global request limit was exceeded.",
        "headers": {
            "Retry-After": {
                "description": "Seconds to wait before retrying.",
                "schema": {"type": "integer"},
            },
        },
    },
}
AUTHENTICATED_RESPONSES = {
    401: {"description": "A valid bearer token is required."},
}
PRIVILEGED_RESPONSES = {
    **AUTHENTICATED_RESPONSES,
    403: {"description": "The authenticated user does not have a required role."},
}

router = APIRouter(prefix="/api", responses=RATE_LIMITED_RESPONSE)


def require_lab_enabled() -> None:
    if not settings.lab_mode_enabled or not settings.enable_vulnerable_labs:
        raise HTTPException(status_code=404, detail="Not found")


def require_sql_lab_enabled() -> None:
    if not settings.lab_mode_enabled or not settings.enable_sql_injection_lab:
        raise HTTPException(status_code=404, detail="Not found")


def audit(db: Session, event_type: str, detail: str = "", actor_id: int | None = None) -> None:
    db.add(AuditLog(event_type=event_type, detail=detail[:500], actor_id=actor_id))


def redact_authorization_note(note: str) -> str:
    note = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [REDACTED]", note)
    return re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED]", note)[:500]


def scan_visibility_filter(user: User):
    if user.role == "admin":
        return None
    if user.role == "moderator":
        return SecurityScan.owner_id.is_not(None)
    return SecurityScan.owner_id == user.id


def get_accessible_scan(db: Session, scan_id: int, user: User) -> SecurityScan:
    query = select(SecurityScan).where(SecurityScan.id == scan_id)
    visibility_filter = scan_visibility_filter(user)
    if visibility_filter is not None:
        query = query.where(visibility_filter)
    scan = db.scalar(query)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def get_user_scan_number(db: Session, scan: SecurityScan) -> int | None:
    if scan.owner_id is None:
        return None
    return db.scalar(
        select(func.count())
        .select_from(SecurityScan)
        .where(
            SecurityScan.owner_id == scan.owner_id,
            SecurityScan.id <= scan.id,
        )
    )


def scan_response(scan: SecurityScan, scan_number: int | None) -> ScanResponse:
    response = ScanResponse.model_validate(scan)
    response.scan_number = scan_number
    return response


@router.post(
    "/auth/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"description": "An account with this email already exists."}},
)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserResponse:
    email = payload.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="Email is already registered")
    user = User(email=email, password_hash=hash_password(payload.password))
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            raise HTTPException(status_code=409, detail="Email is already registered")
        raise
    audit(db, "user.registered", actor_id=user.id)
    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/auth/login",
    response_model=TokenResponse,
    responses={401: {"description": "The email or password is invalid."}},
)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if user is None or not getattr(user, "is_active", True) or not verify_password(payload.password, user.password_hash):
        audit(db, "auth.login_failed", "Credentials rejected")
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")
    audit(db, "auth.login_succeeded", actor_id=user.id)
    db.commit()
    return TokenResponse(access_token=create_access_token(user))


@router.get("/auth/me", response_model=UserResponse, responses=AUTHENTICATED_RESPONSES)
def me(user: User = Depends(get_current_user)) -> UserResponse:
    return user


@router.post("/auth/logout", responses=AUTHENTICATED_RESPONSES)
def logout(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    user.token_version = getattr(user, "token_version", 0) + 1
    audit(db, "auth.logout", actor_id=user.id)
    db.commit()
    return {"status": "logged out"}


@router.post("/auth/deactivate", responses=AUTHENTICATED_RESPONSES)
def deactivate_account(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    user.is_active = False
    user.token_version = getattr(user, "token_version", 0) + 1
    audit(db, "auth.account_deactivated", actor_id=user.id)
    db.commit()
    return {"status": "account deactivated"}


@router.post(
    "/lab/resources",
    response_model=ResourceResponse,
    status_code=201,
    responses=AUTHENTICATED_RESPONSES,
)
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


@router.get(
    "/lab/vulnerable/resources/{resource_id}",
    response_model=ResourceResponse,
    responses={**AUTHENTICATED_RESPONSES, 404: {"description": "The vulnerable lab is disabled or the resource does not exist."}},
)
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


@router.get(
    "/lab/secure/resources/{resource_id}",
    response_model=ResourceResponse,
    responses={**AUTHENTICATED_RESPONSES, 404: {"description": "The resource does not exist or is not owned by the authenticated user."}},
)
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


@router.get(
    "/lab/sql/vulnerable/search",
    response_model=SQLLabSearchResponse,
    responses={**AUTHENTICATED_RESPONSES, 404: {"description": "The SQL injection lab is disabled."}},
)
def vulnerable_sql_search(
    name: str = Query(min_length=1, max_length=100),
    _user: User = Depends(get_current_user),
    _lab_enabled: None = Depends(require_sql_lab_enabled),
) -> SQLLabSearchResponse:
    rows = search_sql_lab(name, vulnerable=True)
    return {"records": rows, "query_mode": "string-concatenated SQL (isolated synthetic table)", "vulnerable": True}


@router.get(
    "/lab/sql/secure/search",
    response_model=SQLLabSearchResponse,
    responses={**AUTHENTICATED_RESPONSES, 404: {"description": "The SQL injection lab is disabled."}},
)
def secure_sql_search(
    name: str = Query(min_length=1, max_length=100),
    _user: User = Depends(get_current_user),
    _lab_enabled: None = Depends(require_sql_lab_enabled),
) -> SQLLabSearchResponse:
    rows = search_sql_lab(name, vulnerable=False)
    return {"records": rows, "query_mode": "parameterized SQL", "vulnerable": False}


@router.get("/rate-limit/config", responses=AUTHENTICATED_RESPONSES)
def rate_limit_configuration(_user: User = Depends(get_current_user)):
    return {
        "global": {
            "limit": settings.rate_limit_global_limit,
            "window_seconds": settings.rate_limit_window_seconds,
        },
        "endpoints": settings.rate_limit_rules,
    }


@router.get("/rate-limit/probe", responses=AUTHENTICATED_RESPONSES)
def rate_limit_probe(_user: User = Depends(get_current_user)):
    return {"status": "request accepted"}


@router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=201,
    responses={
        **AUTHENTICATED_RESPONSES,
        400: {"description": "The target is not an allowed loopback URL."},
        502: {"description": "The local scan target could not be reached."},
    },
)
async def run_scan(payload: ScanRequest, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Explicit target authorization is required")
    safe_target_url = await validate_loopback_target_async(payload.target_url)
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

    scan = SecurityScan(
        owner_id=user.id,
        target_url=safe_target_url,
        findings_count=len(findings),
    )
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
    scan.authorization = ScanAuthorization(
        actor_id=user.id,
        confirmation_note=redact_authorization_note(payload.authorization_note),
    )
    db.add(scan)
    db.flush()
    audit(db, "scan.completed", f"scan_id={scan.id or 'new'}; findings={len(findings)}", user.id)
    db.commit()
    db.refresh(scan)
    return scan_response(scan, get_user_scan_number(db, scan))


@router.post(
    "/scans/openapi",
    response_model=ScanResponse,
    status_code=201,
    responses={
        **AUTHENTICATED_RESPONSES,
        400: {"description": "Authorization was not confirmed or the target is not allowed."},
    },
)
async def run_openapi_security_scan(
    payload: OpenAPIScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Explicit target authorization is required")
    try:
        operations = parse_openapi(payload.openapi_spec)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    safe_base_url = await validate_loopback_target_async(payload.target_url)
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
        or endpoint["probe_error"]
        for endpoint in result.endpoints
    ) else "completed"
    scan = SecurityScan(
        owner_id=user.id,
        target_url=safe_base_url,
        status=scan_status,
        findings_count=len(result.findings),
    )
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
    return scan_response(scan, get_user_scan_number(db, scan))


@router.get("/scans", response_model=list[ScanResponse], responses=AUTHENTICATED_RESPONSES)
def list_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    numbered_scans = (
        select(
            SecurityScan.id.label("scan_id"),
            func.row_number().over(
                partition_by=SecurityScan.owner_id,
                order_by=SecurityScan.id,
            ).label("scan_number"),
        )
        .where(SecurityScan.owner_id.is_not(None))
        .subquery()
    )
    query = (
        select(SecurityScan, numbered_scans.c.scan_number)
        .outerjoin(numbered_scans, numbered_scans.c.scan_id == SecurityScan.id)
        .order_by(SecurityScan.started_at.desc(), SecurityScan.id.desc())
        .limit(50)
    )
    visibility_filter = scan_visibility_filter(user)
    if visibility_filter is not None:
        query = query.where(visibility_filter)
    return [
        scan_response(scan, scan_number)
        for scan, scan_number in db.execute(query)
    ]


@router.get(
    "/scans/{scan_id}",
    response_model=ScanResponse,
    responses={
        **AUTHENTICATED_RESPONSES,
        404: {"description": "The scan does not exist or is not accessible to the authenticated user."},
    },
)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ScanResponse:
    scan = get_accessible_scan(db, scan_id, user)
    return scan_response(scan, get_user_scan_number(db, scan))


@router.get(
    "/scans/{scan_id}/report.pdf",
    responses={
        **AUTHENTICATED_RESPONSES,
        404: {"description": "The scan does not exist or is not accessible to the authenticated user."},
    },
)
async def download_scan_report(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = get_accessible_scan(db, scan_id, user)
    scan_number = get_user_scan_number(db, scan)
    evidence = build_scan_evidence(scan, scan_number)
    generation = await generate_report_assessment(evidence)
    report = create_scan_pdf(scan, scan_number, generation)
    report_number = scan_number if scan_number is not None else scan.id
    return Response(
        content=report,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="AuthShield_Scan_{report_number}_Report.pdf"'},
    )


@router.get(
    "/scans/{scan_id}/report.json",
    responses={
        **AUTHENTICATED_RESPONSES,
        404: {"description": "The scan does not exist or is not accessible to the authenticated user."},
    },
)
async def download_scan_json_report(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = get_accessible_scan(db, scan_id, user)
    scan_number = get_user_scan_number(db, scan)
    evidence = build_scan_evidence(scan, scan_number)
    generation = await generate_report_assessment(evidence)
    report = json.dumps(
        create_scan_json(scan, scan_number, generation),
        ensure_ascii=False,
        indent=2,
    )
    report_number = scan_number if scan_number is not None else scan.id
    return Response(
        content=report,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="AuthShield_Scan_{report_number}_Report.json"'},
    )


@router.post(
    "/scans/{scan_id}/assistant",
    response_model=GroundedAIResponse,
    responses={
        **AUTHENTICATED_RESPONSES,
        404: {"description": "The scan does not exist or is not accessible to the authenticated user."},
        503: {"description": "The local AI assistant is disabled or misconfigured."},
    },
)
async def ask_scan_assistant(
    scan_id: int,
    payload: AssistantRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> GroundedAIResponse:
    scan = get_accessible_scan(db, scan_id, user)
    scan_number = get_user_scan_number(db, scan)
    evidence = build_scan_evidence(scan, scan_number)
    try:
        provider = configured_ai_provider()
    except AIServiceDisabled as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AIServiceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    conversation = [
        {"role": message.role, "content": message.content}
        for message in payload.history
    ]
    try:
        return await provider.generate(
            ASSISTANT_SYSTEM_PROMPTS[payload.explanation_style],
            {
                "scan_evidence": evidence.model_dump(),
                "question": payload.question,
                "conversation_history": conversation,
            },
            GroundedAIResponse,
            evidence.evidence_refs,
        )
    except AIProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/endpoints", response_model=list[EndpointResponse], responses=PRIVILEGED_RESPONSES)
def list_endpoints(db: Session = Depends(get_db), _user: User = Depends(require_roles("admin", "moderator"))):
    return list(db.scalars(select(APIEndpoint).order_by(APIEndpoint.path, APIEndpoint.method)).all())


@router.get(
    "/admin/users",
    response_model=list[AdminUserResponse],
    responses=PRIVILEGED_RESPONSES,
)
def list_users(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles("admin")),
):
    return list(
        db.scalars(select(User).order_by(User.id).offset(offset).limit(limit)).all()
    )


@router.patch(
    "/admin/users/{user_id}",
    response_model=AdminUserResponse,
    responses={
        **PRIVILEGED_RESPONSES,
        404: {"description": "The user does not exist."},
        409: {"description": "The change would leave no active Admin account."},
    },
)
def update_user(
    user_id: int,
    payload: AdminUserUpdate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    removes_active_admin = (
        user.role == "admin"
        and user.is_active
        and (payload.role is not None and payload.role != "admin" or payload.is_active is False)
    )
    if removes_active_admin:
        active_admins = db.scalar(
            select(func.count()).select_from(User).where(
                User.role == "admin",
                User.is_active.is_(True),
            )
        ) or 0
        if active_admins <= 1:
            raise HTTPException(
                status_code=409,
                detail="At least one active Admin account must remain",
            )

    if payload.role is not None and payload.role != user.role:
        previous_role = user.role
        user.role = payload.role
        audit(
            db,
            "user.role_changed",
            f"user_id={user.id}; from={previous_role}; to={user.role}",
            admin.id,
        )
    if payload.is_active is not None and payload.is_active != user.is_active:
        user.is_active = payload.is_active
        user.token_version = getattr(user, "token_version", 0) + 1
        audit(
            db,
            "user.activity_changed",
            f"user_id={user.id}; is_active={user.is_active}",
            admin.id,
        )

    db.commit()
    db.refresh(user)
    return user


@router.get(
    "/admin/audit-logs",
    response_model=list[AuditLogResponse],
    responses=PRIVILEGED_RESPONSES,
)
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles("admin")),
):
    return list(
        db.scalars(
            select(AuditLog)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )


@router.get("/dashboard/summary", responses=PRIVILEGED_RESPONSES)
def dashboard_summary(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "moderator"))):
    severity_query = select(ScanFinding.severity, func.count()).group_by(ScanFinding.severity)
    scan_count_query = select(func.count()).select_from(SecurityScan)
    finding_count_query = select(func.count()).select_from(ScanFinding)
    if user.role == "moderator":
        severity_query = severity_query.join(SecurityScan, ScanFinding.scan_id == SecurityScan.id).where(
            SecurityScan.owner_id.is_not(None)
        )
        scan_count_query = scan_count_query.where(SecurityScan.owner_id.is_not(None))
        finding_count_query = finding_count_query.join(
            SecurityScan, ScanFinding.scan_id == SecurityScan.id
        ).where(SecurityScan.owner_id.is_not(None))
    severity_counts = dict(db.execute(severity_query).all())
    return {
        "endpoints": db.scalar(select(func.count()).select_from(APIEndpoint)) or 0,
        "scans": db.scalar(scan_count_query) or 0,
        "findings": db.scalar(finding_count_query) or 0,
        "severity": {name: severity_counts.get(name, 0) for name in ("critical", "high", "medium", "low")},
        "recent_events": [
            {"event_type": row.event_type, "detail": row.detail, "created_at": row.created_at.isoformat()}
            for row in db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(8)).all()
        ],
    }

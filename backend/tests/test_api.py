import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import httpx
import jwt
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select

from app.main import app
from app.db import SessionLocal
from app.core.config import Settings, settings
from app.models import APIEndpoint, ScanAuthorization, ScanFinding, SecurityScan, User


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def register_and_login(client: TestClient, email: str) -> str:
    response = client.post("/api/auth/register", json={"email": email, "password": "CorrectHorseBattery9!"})
    assert response.status_code == 201
    login = client.post("/api/auth/login", json={"email": email, "password": "CorrectHorseBattery9!"})
    assert login.status_code == 200
    return login.json()["access_token"]


def test_registration_login_and_secure_object_ownership(client: TestClient):
    health = client.get("/health")
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "no-referrer"
    assert health.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"
    suffix = uuid.uuid4().hex
    owner_token = register_and_login(client, f"owner-{suffix}@example.com")
    with SessionLocal() as db:
        owner = db.query(User).filter(User.email == f"owner-{suffix}@example.com").one()
        assert owner.password_hash != "CorrectHorseBattery9!"
        assert owner.role == "user"
    other_token = register_and_login(client, f"other-{suffix}@example.com")
    created = client.post(
        "/api/lab/resources",
        headers={"Authorization": f"Bearer {owner_token}"},
        json={"name": "private", "secret_note": "owner-only"},
    )
    assert created.status_code == 201
    resource_id = created.json()["id"]

    vulnerable = client.get(f"/api/lab/vulnerable/resources/{resource_id}", headers={"Authorization": f"Bearer {other_token}"})
    secure = client.get(f"/api/lab/secure/resources/{resource_id}", headers={"Authorization": f"Bearer {other_token}"})
    assert vulnerable.status_code == 200
    assert vulnerable.json()["secret_note"] == "owner-only"
    assert secure.status_code == 404


def test_documentation_routes_have_scoped_content_security_policies(client: TestClient):
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "SwaggerUIBundle" in docs.text
    docs_csp = docs.headers["content-security-policy"]
    assert "https://cdn.jsdelivr.net" in docs_csp
    assert "'unsafe-inline'" in docs_csp
    assert "'unsafe-eval'" not in docs_csp

    redoc = client.get("/redoc")
    assert redoc.status_code == 200
    assert "<redoc" in redoc.text
    redoc_csp = redoc.headers["content-security-policy"]
    assert "https://cdn.jsdelivr.net" in redoc_csp
    assert "https://fonts.googleapis.com" in redoc_csp
    assert "https://cdn.redoc.ly" in redoc_csp
    assert "worker-src blob:" in redoc_csp
    assert "'unsafe-inline'" in redoc_csp
    assert "'unsafe-eval'" not in redoc_csp

    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert openapi.json()["openapi"].startswith("3.")
    assert openapi.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert "'unsafe-inline'" not in openapi.headers["content-security-policy"]

    api = client.get("/api/auth/me")
    assert api.status_code == 401
    assert api.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert "'unsafe-inline'" not in api.headers["content-security-policy"]


def test_lifespan_registers_all_api_endpoints(client: TestClient):
    expected = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        if path.startswith("/api/")
        for method in operations
        if method in {"get", "post", "put", "patch", "delete"}
    }
    with SessionLocal() as db:
        recorded = set(db.execute(select(APIEndpoint.method, APIEndpoint.path)).tuples())

    assert expected
    assert expected.issubset(recorded)


def test_openapi_documents_runtime_error_responses(client: TestClient):
    paths = app.openapi()["paths"]
    register = paths["/api/auth/register"]["post"]["responses"]
    login = paths["/api/auth/login"]["post"]["responses"]
    authenticated = paths["/api/auth/me"]["get"]["responses"]
    scan_history = paths["/api/scans"]["get"]["responses"]
    limited = paths["/api/rate-limit/probe"]["get"]["responses"]
    scan = paths["/api/scans"]["post"]["responses"]
    report = paths["/api/scans/{scan_id}/report.pdf"]["get"]["responses"]

    assert "409" in register
    assert "401" in login
    assert "401" in authenticated
    assert "401" in scan_history
    assert "429" in limited
    assert "Retry-After" in limited["429"]["headers"]
    assert {"400", "401", "502", "429"}.issubset(scan)
    assert {"401", "404", "429"}.issubset(report)


@pytest.mark.parametrize(
    ("method", "path", "kwargs"),
    (
        ("GET", "/api/auth/me", {}),
        ("POST", "/api/lab/resources", {"json": {"name": "sample", "secret_note": "private"}}),
        ("GET", "/api/lab/vulnerable/resources/999999", {}),
        ("GET", "/api/lab/secure/resources/999999", {}),
        ("GET", "/api/lab/sql/vulnerable/search?name=Alex", {}),
        ("GET", "/api/lab/sql/secure/search?name=Alex", {}),
        ("GET", "/api/rate-limit/config", {}),
        ("GET", "/api/rate-limit/probe", {}),
        (
            "POST",
            "/api/scans",
            {
                "json": {
                    "target_url": "http://127.0.0.1:8000",
                    "authorization_confirmed": True,
                    "authorization_note": "Controlled local test authorization",
                },
            },
        ),
        (
            "POST",
            "/api/scans/openapi",
            {
                "json": {
                    "target_url": "http://127.0.0.1:8000",
                    "openapi_spec": {
                        "openapi": "3.1.0",
                        "info": {"title": "Authorization check", "version": "1"},
                        "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
                    },
                    "authorization_confirmed": True,
                    "authorization_note": "Controlled local test",
                },
            },
        ),
        ("GET", "/api/scans", {}),
        ("GET", "/api/scans/999999/report.pdf", {}),
        ("GET", "/api/scans/999999/report.json", {}),
        ("GET", "/api/endpoints", {}),
        ("GET", "/api/dashboard/summary", {}),
    ),
)
def test_protected_api_endpoints_reject_missing_bearer_token(
    client: TestClient,
    method: str,
    path: str,
    kwargs: dict,
):
    response = client.request(method, path, **kwargs)

    assert response.status_code == 401, path
    assert response.headers["www-authenticate"] == "Bearer"


def test_registration_rejects_duplicate_email_and_invalid_input(client: TestClient):
    email = f"signup-{uuid.uuid4().hex}@example.com"
    password = "CorrectHorseBattery9!"

    created = client.post("/api/auth/register", json={"email": email, "password": password})
    assert created.status_code == 201
    assert created.json()["email"] == email
    assert created.json()["role"] == "user"

    duplicate = client.post("/api/auth/register", json={"email": email, "password": password})
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "Email is already registered"

    invalid_email = client.post("/api/auth/register", json={"email": "not-an-email", "password": password})
    assert invalid_email.status_code == 422

    weak_password = client.post(
        "/api/auth/register",
        json={"email": f"weak-{uuid.uuid4().hex}@example.com", "password": "short"},
    )
    assert weak_password.status_code == 422
    assert client.post("/api/auth/register", json={}).status_code == 422

    wrong_password = client.post(
        "/api/auth/login",
        json={"email": email, "password": "IncorrectPassword123"},
    )
    assert wrong_password.status_code == 401


def test_jwt_requires_expiration_and_subject_claims(client: TestClient):
    for claims in (
        {"sub": "1"},
        {"exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        {"sub": "1", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
    ):
        token = jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)
        response = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401


def test_logout_invalidates_existing_token(client: TestClient):
    email = f"logout-{uuid.uuid4().hex}@example.com"
    token = register_and_login(client, email)
    assert client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    ).status_code == 200
    logout = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert logout.status_code == 200
    assert client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    ).status_code == 401


def test_account_deactivation_invalidates_login_and_existing_token(client: TestClient):
    email = f"deactivate-{uuid.uuid4().hex}@example.com"
    token = register_and_login(client, email)
    response = client.post(
        "/api/auth/deactivate",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert client.post(
        "/api/auth/login",
        json={"email": email, "password": "CorrectHorseBattery9!"},
    ).status_code == 401
    assert client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    ).status_code == 401


def test_settings_reject_placeholder_and_unisolated_lab_configuration():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            jwt_secret="replace-with-a-long-random-secret",
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            jwt_secret="authshield-test-secret-long-enough-123456789",
            enable_vulnerable_labs=True,
            lab_mode_enabled=False,
        )


@pytest.mark.parametrize(
    "overrides",
    (
        {"jwt_secret": "short"},
        {"jwt_algorithm": "HS512"},
        {"cors_origins": "*"},
        {"scanner_timeout_seconds": 31},
    ),
)
def test_settings_reject_weak_or_unsafe_security_configuration(overrides):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **overrides)


def test_invalid_login_and_scanner_safety_boundaries(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    login = client.post("/api/auth/login", json={"email": "missing@example.com", "password": "wrong"})
    assert login.status_code == 401
    email = f"scanner-{uuid.uuid4().hex}@example.com"
    token = register_and_login(client, email)
    headers = {"Authorization": f"Bearer {token}"}

    unconfirmed = client.post(
        "/api/scans",
        headers=headers,
        json={
            "target_url": "http://localhost:8000/health",
            "authorization_confirmed": False,
            "authorization_note": "I own this local test API.",
        },
    )
    assert unconfirmed.status_code == 400

    external = client.post(
        "/api/scans",
        headers=headers,
        json={
            "target_url": "http://example.com",
            "authorization_confirmed": True,
            "authorization_note": "I own this local test API.",
        },
    )
    assert external.status_code == 400
    with monkeypatch.context() as dns_patch:
        dns_patch.setattr(
            "app.scanner.safety.socket.getaddrinfo",
            lambda *_args, **_kwargs: [("IPv4", None, None, None, ("203.0.113.20", 8000))],
        )
        rebinding = client.post(
            "/api/scans",
            headers=headers,
            json={
                "target_url": "http://localhost:8000/health",
                "authorization_confirmed": True,
                "authorization_note": "I own this local test API.",
            },
        )
        assert rebinding.status_code == 400

    client_options = {}

    class FakeAsyncClient:
        def __init__(self, **_kwargs):
            client_options.update(_kwargs)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        def stream(self, method: str, url: str):
            request = httpx.Request("GET", url)
            return FakeStreamResponse(request)

    class FakeStreamResponse:
        def __init__(self, request):
            self.status_code = 200
            self.headers = {}
            self.request = request

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

    monkeypatch.setattr("app.routes.httpx.AsyncClient", FakeAsyncClient)
    local = client.post(
        "/api/scans",
        headers=headers,
        json={
            "target_url": "http://localhost:8000/health",
            "authorization_confirmed": True,
            "authorization_note": "I own this local test API.",
        },
    )
    assert local.status_code == 201
    assert local.json()["scan_number"] == 1
    assert local.json()["findings_count"] == 3
    assert all(finding["confidence"] == "high" for finding in local.json()["results"])
    assert all(finding["details"]["request_evidence"] for finding in local.json()["results"])
    assert client_options["trust_env"] is False
    assert client_options["follow_redirects"] is False


    scan_id = local.json()["id"]
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        scan = db.get(SecurityScan, scan_id)
        authorization = db.scalar(
            select(ScanAuthorization).where(ScanAuthorization.scan_id == scan_id)
        )
        assert user is not None
        assert scan is not None
        assert scan.owner_id == user.id
        assert authorization is not None
        assert authorization.actor_id == user.id
        assert authorization.confirmation_note == "I own this local test API."


def test_authenticated_user_can_create_openapi_scan_with_confirmation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
):
    email = f"openapi-user-{uuid.uuid4().hex}@example.com"
    token = register_and_login(client, email)
    headers = {"Authorization": f"Bearer {token}"}
    payload = {
        "target_url": "http://127.0.0.1:8000",
        "openapi_spec": {
            "openapi": "3.1.0",
            "info": {"title": "Authorized local test", "version": "1"},
            "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
        },
        "authorization_confirmed": True,
        "authorization_note": "I own this local API; Bearer temporary-test-token",
    }

    async def fake_openapi_scan(**_kwargs):
        return SimpleNamespace(findings=[], endpoints=[])

    monkeypatch.setattr("app.routes.run_openapi_scan", fake_openapi_scan)
    unconfirmed = client.post(
        "/api/scans/openapi",
        headers=headers,
        json={**payload, "authorization_confirmed": False},
    )
    assert unconfirmed.status_code == 400

    created = client.post("/api/scans/openapi", headers=headers, json=payload)
    assert created.status_code == 201
    assert created.json()["scan_number"] == 1
    scan_id = created.json()["id"]

    second_created = client.post("/api/scans/openapi", headers=headers, json=payload)
    assert second_created.status_code == 201
    assert second_created.json()["scan_number"] == 2
    assert second_created.json()["id"] != scan_id

    other_email = f"openapi-other-{uuid.uuid4().hex}@example.com"
    other_token = register_and_login(client, other_email)
    other_created = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {other_token}"},
        json=payload,
    )
    assert other_created.status_code == 201
    assert other_created.json()["scan_number"] == 1
    assert other_created.json()["id"] != scan_id

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        scan = db.get(SecurityScan, scan_id)
        authorization = db.scalar(
            select(ScanAuthorization).where(ScanAuthorization.scan_id == scan_id)
        )
        assert user is not None
        assert scan is not None
        assert scan.owner_id == user.id
        assert authorization is not None
        assert authorization.actor_id == user.id
        assert "temporary-test-token" not in authorization.confirmation_note
        assert "[REDACTED]" in authorization.confirmation_note


def test_scan_history_results_and_reports_follow_owner_and_role_boundaries(client: TestClient):
    owner_email = f"scan-owner-{uuid.uuid4().hex}@example.com"
    other_email = f"scan-other-{uuid.uuid4().hex}@example.com"
    moderator_email = f"scan-moderator-{uuid.uuid4().hex}@example.com"
    admin_email = f"scan-admin-{uuid.uuid4().hex}@example.com"
    owner_token = register_and_login(client, owner_email)
    other_token = register_and_login(client, other_email)
    moderator_token = register_and_login(client, moderator_email)
    admin_token = register_and_login(client, admin_email)

    def add_scan(db, owner_id: int | None, target: str, title: str) -> int:
        scan = SecurityScan(
            owner_id=owner_id,
            target_url=target,
            status="completed",
            findings_count=1,
        )
        scan.results.append(ScanFinding(
            title=title,
            category="testing",
            severity="high",
            endpoint="/health",
            description=f"{title} description",
            evidence=f"{title} evidence",
            status="confirmed",
        ))
        db.add(scan)
        db.flush()
        return scan.id

    with SessionLocal() as db:
        owner = db.scalar(select(User).where(User.email == owner_email))
        other = db.scalar(select(User).where(User.email == other_email))
        moderator = db.scalar(select(User).where(User.email == moderator_email))
        admin = db.scalar(select(User).where(User.email == admin_email))
        assert owner is not None and other is not None
        assert moderator is not None and admin is not None
        moderator.role = "moderator"
        admin.role = "admin"
        owner_scan_id = add_scan(db, owner.id, "http://127.0.0.1:8000/owner", "Owner finding")
        other_scan_id = add_scan(db, other.id, "http://127.0.0.1:8000/other", "Other finding")
        owner_second_scan_id = add_scan(db, owner.id, "http://127.0.0.1:8000/owner-second", "Owner second finding")
        other_second_scan_id = add_scan(db, other.id, "http://127.0.0.1:8000/other-second", "Other second finding")
        legacy_scan_id = add_scan(db, None, "http://127.0.0.1:8000/legacy", "Legacy finding")
        db.commit()

    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    other_headers = {"Authorization": f"Bearer {other_token}"}
    moderator_headers = {"Authorization": f"Bearer {moderator_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    owner_history = client.get("/api/scans", headers=owner_headers)
    assert owner_history.status_code == 200
    assert [(scan["id"], scan["scan_number"]) for scan in owner_history.json()] == [
        (owner_second_scan_id, 2),
        (owner_scan_id, 1),
    ]
    owner_detail = client.get(f"/api/scans/{owner_scan_id}", headers=owner_headers).json()
    assert owner_detail["scan_number"] == 1
    assert owner_detail["results"][0]["title"] == "Owner finding"
    assert client.get(f"/api/scans/{other_scan_id}", headers=owner_headers).status_code == 404
    assert client.get(f"/api/scans/{legacy_scan_id}", headers=owner_headers).status_code == 404
    assert client.get(f"/api/scans/{other_scan_id}/report.pdf", headers=owner_headers).status_code == 404
    assert client.get(f"/api/scans/{other_scan_id}/report.json", headers=owner_headers).status_code == 404
    assert client.get(f"/api/scans/{legacy_scan_id}/report.pdf", headers=owner_headers).status_code == 404
    assert client.get(f"/api/scans/{legacy_scan_id}/report.json", headers=owner_headers).status_code == 404
    own_pdf_report = client.get(f"/api/scans/{owner_second_scan_id}/report.pdf", headers=owner_headers)
    assert own_pdf_report.status_code == 200
    assert own_pdf_report.content.startswith(b"%PDF-")
    assert len(own_pdf_report.content) > 1000
    assert own_pdf_report.headers["content-disposition"].endswith('"AuthShield_Scan_2_Report.pdf"')
    own_json_report = client.get(f"/api/scans/{owner_scan_id}/report.json", headers=owner_headers)
    assert own_json_report.status_code == 200
    assert own_json_report.json()["findings"][0]["title"] == "Owner finding"
    assert own_json_report.json()["scan"]["scan_number"] == 1
    assert client.get("/api/dashboard/summary", headers=owner_headers).status_code == 403
    assert client.get("/api/endpoints", headers=owner_headers).status_code == 403

    other_history = client.get("/api/scans", headers=other_headers)
    assert [(scan["id"], scan["scan_number"]) for scan in other_history.json()] == [
        (other_second_scan_id, 2),
        (other_scan_id, 1),
    ]
    other_json_report = client.get(f"/api/scans/{other_scan_id}/report.json", headers=other_headers)
    assert other_json_report.status_code == 200
    assert other_json_report.json()["scan"]["scan_number"] == 1
    assert client.get(f"/api/scans/{owner_scan_id}/report.json", headers=other_headers).status_code == 404

    moderator_history = client.get("/api/scans", headers=moderator_headers)
    assert moderator_history.status_code == 200
    moderator_scans = {scan["id"]: scan["scan_number"] for scan in moderator_history.json()}
    moderator_scan_ids = set(moderator_scans)
    assert {owner_scan_id, owner_second_scan_id, other_scan_id, other_second_scan_id}.issubset(moderator_scan_ids)
    assert moderator_scans[owner_second_scan_id] == 2
    assert moderator_scans[other_second_scan_id] == 2
    assert legacy_scan_id not in moderator_scan_ids
    assert client.get(f"/api/scans/{other_scan_id}", headers=moderator_headers).status_code == 200
    assert client.get(f"/api/scans/{legacy_scan_id}", headers=moderator_headers).status_code == 404
    assert client.get(f"/api/scans/{legacy_scan_id}/report.pdf", headers=moderator_headers).status_code == 404
    assert client.get(f"/api/scans/{legacy_scan_id}/report.json", headers=moderator_headers).status_code == 404
    moderator_summary = client.get("/api/dashboard/summary", headers=moderator_headers)
    assert moderator_summary.status_code == 200

    admin_history = client.get("/api/scans", headers=admin_headers)
    assert admin_history.status_code == 200
    admin_scans = {scan["id"]: scan["scan_number"] for scan in admin_history.json()}
    admin_scan_ids = set(admin_scans)
    assert moderator_scan_ids.issubset(admin_scan_ids)
    assert legacy_scan_id in admin_scan_ids
    assert admin_scans[owner_scan_id] == 1
    assert admin_scans[owner_second_scan_id] == 2
    assert admin_scans[other_scan_id] == 1
    assert admin_scans[other_second_scan_id] == 2
    assert admin_scans[legacy_scan_id] is None
    assert client.get(f"/api/scans/{legacy_scan_id}", headers=admin_headers).status_code == 200
    assert client.get(f"/api/scans/{legacy_scan_id}/report.pdf", headers=admin_headers).status_code == 200
    assert client.get(f"/api/scans/{legacy_scan_id}/report.json", headers=admin_headers).status_code == 200
    admin_summary = client.get("/api/dashboard/summary", headers=admin_headers)
    assert admin_summary.status_code == 200
    assert admin_summary.json()["scans"] == moderator_summary.json()["scans"] + 1
    assert admin_summary.json()["findings"] == moderator_summary.json()["findings"] + 1


def test_admin_user_management_and_audit_logs_are_admin_only(client: TestClient):
    user_email = f"managed-{uuid.uuid4().hex}@example.com"
    moderator_email = f"legacy-moderator-{uuid.uuid4().hex}@example.com"
    admin_email = f"manager-{uuid.uuid4().hex}@example.com"
    user_token = register_and_login(client, user_email)
    moderator_token = register_and_login(client, moderator_email)
    admin_token = register_and_login(client, admin_email)

    with SessionLocal() as db:
        moderator = db.scalar(select(User).where(User.email == moderator_email))
        admin = db.scalar(select(User).where(User.email == admin_email))
        user = db.scalar(select(User).where(User.email == user_email))
        assert moderator is not None and admin is not None and user is not None
        moderator.role = "moderator"
        admin.role = "admin"
        for existing_admin in db.scalars(
            select(User).where(User.role == "admin", User.id != admin.id)
        ):
            existing_admin.role = "user"
        user_id = user.id
        admin_id = admin.id
        db.commit()

    user_headers = {"Authorization": f"Bearer {user_token}"}
    moderator_headers = {"Authorization": f"Bearer {moderator_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    for headers in (user_headers, moderator_headers):
        assert client.get("/api/admin/users", headers=headers).status_code == 403
        assert client.get("/api/admin/audit-logs", headers=headers).status_code == 403
        assert client.patch(
            f"/api/admin/users/{user_id}",
            headers=headers,
            json={"role": "admin"},
        ).status_code == 403

    users = client.get("/api/admin/users?limit=1", headers=admin_headers)
    assert users.status_code == 200
    assert len(users.json()) == 1
    assert client.patch(
        "/api/admin/users/999999",
        headers=admin_headers,
        json={"role": "admin"},
    ).status_code == 404

    role_change = client.patch(
        f"/api/admin/users/{user_id}",
        headers=admin_headers,
        json={"role": "admin"},
    )
    assert role_change.status_code == 200
    assert role_change.json()["role"] == "admin"

    deactivation = client.patch(
        f"/api/admin/users/{user_id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert deactivation.status_code == 200
    assert deactivation.json()["is_active"] is False
    assert client.get("/api/auth/me", headers=user_headers).status_code == 401
    assert client.post(
        "/api/auth/login",
        json={"email": user_email, "password": "CorrectHorseBattery9!"},
    ).status_code == 401

    last_admin_demotion = client.patch(
        f"/api/admin/users/{admin_id}",
        headers=admin_headers,
        json={"role": "user"},
    )
    assert last_admin_demotion.status_code == 409

    audit_logs = client.get("/api/admin/audit-logs?limit=200", headers=admin_headers)
    assert audit_logs.status_code == 200
    event_types = {event["event_type"] for event in audit_logs.json()}
    assert "user.role_changed" in event_types
    assert "user.activity_changed" in event_types

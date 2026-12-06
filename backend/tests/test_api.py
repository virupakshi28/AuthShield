import uuid
from datetime import datetime, timedelta, timezone

import pytest
import httpx
import jwt
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import app
from app.db import SessionLocal
from app.core.config import Settings, settings
from app.models import SecurityScan, User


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


def test_jwt_requires_expiration_and_subject_claims(client: TestClient):
    for claims in (
        {"sub": "1"},
        {"exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        {"sub": "1", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
    ):
        token = jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)
        response = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401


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
    token = register_and_login(client, f"scanner-{uuid.uuid4().hex}@example.com")

    denied = client.post(
        "/api/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_url": "http://localhost:8000/health"},
    )
    assert denied.status_code == 403
    with SessionLocal() as db:
        user = db.query(User).filter(User.email.startswith("scanner-")).order_by(User.id.desc()).first()
        assert user is not None
        user.role = "admin"
        db.commit()

    external = client.post(
        "/api/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_url": "http://example.com"},
    )
    assert external.status_code == 400
    with monkeypatch.context() as dns_patch:
        dns_patch.setattr(
            "app.scanner.safety.socket.getaddrinfo",
            lambda *_args, **_kwargs: [("IPv4", None, None, None, ("203.0.113.20", 8000))],
        )
        rebinding = client.post(
            "/api/scans",
            headers={"Authorization": f"Bearer {token}"},
            json={"target_url": "http://localhost:8000/health"},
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
        headers={"Authorization": f"Bearer {token}"},
        json={"target_url": "http://localhost:8000/health"},
    )
    assert local.status_code == 201
    assert local.json()["findings_count"] == 3
    assert all(finding["confidence"] == "high" for finding in local.json()["results"])
    assert all(finding["details"]["request_evidence"] for finding in local.json()["results"])
    assert client_options["trust_env"] is False
    assert client_options["follow_redirects"] is False


def test_scan_history_reports_and_security_analytics_require_privileged_role(client: TestClient):
    token = register_and_login(client, f"reader-{uuid.uuid4().hex}@example.com")
    with SessionLocal() as db:
        scan = SecurityScan(target_url="http://127.0.0.1:8000", status="completed", findings_count=0)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id

    headers = {"Authorization": f"Bearer {token}"}
    protected_paths = (
        "/api/scans",
        f"/api/scans/{scan_id}/report.pdf",
        f"/api/scans/{scan_id}/report.json",
        "/api/dashboard/summary",
        "/api/endpoints",
    )
    for path in protected_paths:
        response = client.get(path, headers=headers)
        assert response.status_code == 403, path

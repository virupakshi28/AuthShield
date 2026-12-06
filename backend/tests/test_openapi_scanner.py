import json
import uuid

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import AuditLog, SecurityScan, User
from app.scanner.openapi import parse_openapi
from app.scanner.safety import validate_loopback_target
from fastapi import HTTPException


SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Local test API", "version": "1.0"},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/secure/{resource_id}": {
            "parameters": [{"name": "resource_id", "in": "path", "required": True, "schema": {"type": "string"}, "example": "example-1"}],
            "get": {
                "operationId": "readSecureResource",
                "responses": {"200": {"description": "OK", "content": {"application/json": {}}}, "401": {"description": "Unauthorized"}},
            },
            "post": {"operationId": "createResource", "responses": {"201": {"description": "Created"}}},
        },
        "/safe": {
            "get": {
                "operationId": "safeRead",
                "responses": {"200": {"description": "OK", "content": {"application/json": {}}}},
            }
        },
        "/redirect": {
            "get": {
                "operationId": "redirectRead",
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}

probe_api = FastAPI()
probe_calls: list[tuple[str, str, str | None]] = []
write_calls = 0
redirect_followed = False
throttled_calls = 0


@probe_api.get("/secure/{resource_id}")
async def read_resource(resource_id: str, request: Request):
    authorization = request.headers.get("authorization")
    probe_calls.append(("GET", f"/secure/{resource_id}", authorization))
    if not authorization:
        return JSONResponse(status_code=401, content={"detail": "unauthorized"})
    return {"id": resource_id, "private_value": "owner-data"}


@probe_api.get("/secure-denied/{resource_id}")
async def read_resource_with_ownership_check(resource_id: str, request: Request):
    authorization = request.headers.get("authorization")
    if not authorization or authorization == "Bearer other-denied":
        return JSONResponse(status_code=404, content={"detail": "not found"})
    return {"id": resource_id, "private_value": "owner-data"}


@probe_api.post("/secure/{resource_id}")
async def write_resource(resource_id: str):
    global write_calls
    write_calls += 1
    return {"id": resource_id}


@probe_api.get("/safe")
async def safe_read(request: Request):
    probe_calls.append(("GET", "/safe", request.headers.get("authorization")))
    if not request.headers.get("authorization"):
        return JSONResponse(status_code=401, content={"detail": "unauthorized"})
    return {"status": "ok"}


@probe_api.get("/redirect")
async def redirect_read():
    return RedirectResponse("http://127.0.0.1:8000/should-not-be-requested")


@probe_api.get("/should-not-be-requested")
async def redirect_target():
    global redirect_followed
    redirect_followed = True
    return Response(status_code=200)


@probe_api.get("/throttled")
async def throttled():
    global throttled_calls
    throttled_calls += 1
    return Response(status_code=429, headers={"Retry-After": "1"})


@probe_api.get("/public")
async def public_without_auth():
    return {"message": "spec-required-auth"}


@probe_api.get("/bad-json")
async def bad_json():
    return Response(content="{invalid-json", media_type="application/json")


def register_admin(client: TestClient) -> str:
    email = f"openapi-{uuid.uuid4().hex}@example.com"
    password = "CorrectHorseBattery9!"
    assert client.post("/api/auth/register", json={"email": email, "password": password}).status_code == 201
    token = client.post("/api/auth/login", json={"email": email, "password": password}).json()["access_token"]
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).one()
        user.role = "admin"
        db.commit()
    return token


@pytest.fixture
def client():
    global write_calls, redirect_followed, throttled_calls
    probe_calls.clear()
    write_calls = 0
    redirect_followed = False
    throttled_calls = 0

    def local_client(timeout: float):
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=probe_api),
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )

    from app.scanner import engine

    original_factory = engine.create_client
    engine.create_client = local_client
    with TestClient(app) as test_client:
        yield test_client
    engine.create_client = original_factory


def test_openapi_parser_discovers_methods_and_safely_encodes_path_examples():
    operations = parse_openapi(SPEC)
    assert [(operation.method, operation.path) for operation in operations] == [
        ("GET", "/secure/{resource_id}"),
        ("POST", "/secure/{resource_id}"),
        ("GET", "/safe"),
        ("GET", "/redirect"),
    ]
    assert operations[0].concrete_path() == "/secure/example-1"
    assert operations[0].security_required
    encoded_example = parse_openapi({
        "openapi": "3.0.3",
        "paths": {
            "/items/{item_id}": {
                "parameters": [{"name": "item_id", "in": "path", "example": "part/one"}],
                "get": {"responses": {"200": {"description": "OK"}}},
            }
        },
    })[0]
    assert encoded_example.concrete_path() == "/items/part%2Fone"
    assert not parse_openapi({
        "openapi": "3.0.3",
        "paths": {"/public": {"get": {"security": [], "responses": {"200": {"description": "OK"}}}}},
    })[0].security_required


def test_target_dns_resolution_is_pinned_and_non_loopback_answers_are_rejected(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "app.scanner.safety.socket.getaddrinfo",
        lambda *_args, **_kwargs: [("IPv4", None, None, None, ("127.0.0.7", 8000))],
    )
    assert validate_loopback_target("http://localhost:8000/api") == "http://127.0.0.7:8000/api"

    monkeypatch.setattr(
        "app.scanner.safety.socket.getaddrinfo",
        lambda *_args, **_kwargs: [("IPv4", None, None, None, ("203.0.113.20", 8000))],
    )
    with pytest.raises(HTTPException) as error:
        validate_loopback_target("http://localhost:8000")
    assert error.value.status_code == 400


def test_openapi_scan_persists_redacted_evidence_and_respects_safe_methods(client: TestClient):
    global write_calls, redirect_followed
    app_token = register_admin(client)
    payload = {
        "target_url": "http://127.0.0.1:8000",
        "openapi_spec": SPEC,
        "authorization_confirmed": True,
        "authorization_note": "I own this local API; Bearer scope-token-never-store",
        "bearer_token": "primary-token-never-store",
        "alternate_bearer_token": "alternate-token-never-store",
        "bola_cases": [
            {
                "operation_path": "/secure/{resource_id}",
                "path_parameters": {"resource_id": "owner-resource"},
                "owner_token": "owner-token-never-store",
                "other_token": "other-token-never-store",
                "resource_owned_by_owner": True,
                "accounts_are_distinct": True,
            },
            {
                "operation_path": "/secure/{resource_id}",
                "path_parameters": {"resource_id": "owner-resource"},
                "owner_token": "owner-token-never-store",
                "other_token": "other-token-never-store",
                "resource_owned_by_owner": True,
                "accounts_are_distinct": True,
            },
        ],
        "rate_limit_operation": "/safe",
    }

    response = client.post("/api/scans/openapi", headers={"Authorization": f"Bearer {app_token}"}, json=payload)
    assert response.status_code == 201, response.text
    result = response.json()

    assert len(result["endpoints"]) == 4
    post_endpoint = next(endpoint for endpoint in result["endpoints"] if endpoint["method"] == "POST")
    assert post_endpoint["probe_status"] == "skipped_method"
    assert write_calls == 0
    secure_endpoint = next(endpoint for endpoint in result["endpoints"] if endpoint["path"] == "/secure/{resource_id}")
    assert secure_endpoint["anonymous_status"] == 401
    assert secure_endpoint["authenticated_status"] == 200
    assert secure_endpoint["alternate_status"] == 200
    bola_evidence = json.loads(secure_endpoint["bola_evidence"])
    assert len(bola_evidence) == 2
    assert bola_evidence[0]["result"] == "cross_account_access_confirmed"
    assert result["findings_count"] > 0
    assert any(finding["category"] == "security_headers" and finding["status"] == "confirmed" for finding in result["results"])
    bola = next(finding for finding in result["results"] if finding["category"] == "bola")
    assert sum(finding["category"] == "bola" for finding in result["results"]) == 1
    assert bola["status"] == "confirmed"
    assert bola["confidence"] == "high"
    assert bola["details"]["remediation"]
    assert "REDACTED" in bola["details"]["request_evidence"]
    assert "owner-resource" not in bola["details"]["request_evidence"]
    assert "never-store" not in response.text
    assert '"body_saved": false' in bola["details"]["response_evidence"]
    rate_finding = next(finding for finding in result["results"] if finding["category"] == "rate_limiting")
    assert rate_finding["status"] == "potential"
    assert rate_finding["confidence"] == "low"

    redirect_endpoint = next(endpoint for endpoint in result["endpoints"] if endpoint["path"] == "/redirect")
    assert redirect_endpoint["anonymous_status"] == 307
    assert redirect_followed is False
    rate_endpoint = next(endpoint for endpoint in result["endpoints"] if endpoint["path"] == "/safe")
    assert json.loads(rate_endpoint["rate_limit_evidence"])["requests"] == 3
    assert rate_endpoint["probe_status"] == "rate_limit_not_observed"
    assert "never-store" not in response.text

    with SessionLocal() as db:
        stored = db.get(SecurityScan, result["id"])
        assert stored is not None
        assert stored.authorization is not None
        assert stored.authorization.actor_id is not None
        assert "scope-token-never-store" not in stored.authorization.confirmation_note
        assert "[REDACTED]" in stored.authorization.confirmation_note
        persisted_evidence = json.dumps([
            {
                "evidence": finding.evidence,
                "details": {
                    "request": finding.details.request_evidence,
                    "response": finding.details.response_evidence,
                },
            }
            for finding in stored.results
            if finding.details is not None
        ])
        for secret in (
            "primary-token-never-store",
            "alternate-token-never-store",
            "owner-token-never-store",
            "other-token-never-store",
        ):
            assert secret not in persisted_evidence
        assert db.query(AuditLog).filter(AuditLog.event_type == "scan.openapi_completed").count() == 1


def test_openapi_scan_requires_explicit_permission_and_loopback_target(client: TestClient):
    app_token = register_admin(client)
    base = {
        "target_url": "http://127.0.0.1:8000",
        "openapi_spec": SPEC,
        "authorization_note": "Authorized local test instance",
    }
    no_consent = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {app_token}"},
        json={**base, "authorization_confirmed": False},
    )
    assert no_consent.status_code == 400
    external = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {app_token}"},
        json={**base, "authorization_confirmed": True, "target_url": "http://example.com"},
    )
    assert external.status_code == 400


def test_openapi_validation_errors_do_not_echo_submitted_tokens(client: TestClient):
    app_token = register_admin(client)
    response = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {app_token}"},
        json={
            "target_url": "http://127.0.0.1:8000",
            "openapi_spec": SPEC,
            "authorization_confirmed": True,
            "authorization_note": "Authorized local test instance",
            "bearer_token": "super-secret-token" + "\r\nInjected: true",
        },
    )
    assert response.status_code == 422
    assert "super-secret-token" not in response.text


def test_scanner_reports_security_mismatch_and_invalid_json_response(client: TestClient):
    app_token = register_admin(client)
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Behavior checks", "version": "1"},
        "paths": {
            "/public": {
                "get": {
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "JSON", "content": {"application/json": {}}}},
                }
            },
            "/bad-json": {
                "get": {
                    "security": [],
                    "responses": {"200": {"description": "JSON", "content": {"application/json": {}}}},
                }
            },
        },
    }
    response = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {app_token}"},
        json={
            "target_url": "http://127.0.0.1:8000",
            "openapi_spec": spec,
            "authorization_confirmed": True,
            "authorization_note": "Authorized local behavior test",
        },
    )
    assert response.status_code == 201, response.text
    findings = response.json()["results"]
    assert any(item["category"] == "authentication" and item["status"] == "potential" for item in findings)
    assert any(item["category"] == "response_validation" and "JSON" in item["title"] for item in findings)


def test_rate_limit_check_records_observed_throttling(client: TestClient):
    global throttled_calls
    app_token = register_admin(client)
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Rate limit test", "version": "1"},
        "paths": {"/throttled": {"get": {"security": [], "responses": {"429": {"description": "Throttled"}}}}},
    }
    response = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {app_token}"},
        json={
            "target_url": "http://127.0.0.1:8000",
            "openapi_spec": spec,
            "authorization_confirmed": True,
            "authorization_note": "Authorized local rate-limit test",
            "rate_limit_operation": "/throttled",
        },
    )
    assert response.status_code == 201, response.text
    endpoint = response.json()["endpoints"][0]
    assert endpoint["probe_status"] == "rate_limit_observed"
    assert json.loads(endpoint["rate_limit_evidence"]) == {"requests": 3, "statuses": [429, 429, 429]}
    assert throttled_calls == 4
    assert not any(finding["category"] == "rate_limiting" for finding in response.json()["results"])


def test_bola_probe_records_denied_cross_account_access(client: TestClient):
    app_token = register_admin(client)
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Authorization check", "version": "1"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/secure-denied/{resource_id}": {
                "parameters": [{"name": "resource_id", "in": "path", "required": True, "example": "example-id"}],
                "get": {"responses": {"200": {"description": "Owned"}, "404": {"description": "Denied"}}},
            }
        },
    }
    response = client.post(
        "/api/scans/openapi",
        headers={"Authorization": f"Bearer {app_token}"},
        json={
            "target_url": "http://127.0.0.1:8000",
            "openapi_spec": spec,
            "authorization_confirmed": True,
            "authorization_note": "Authorized local BOLA verification",
            "bola_cases": [{
                "operation_path": "/secure-denied/{resource_id}",
                "path_parameters": {"resource_id": "owned-test-object"},
                "owner_token": "owner-allowed",
                "other_token": "other-denied",
                "resource_owned_by_owner": True,
                "accounts_are_distinct": True,
            }],
        },
    )
    assert response.status_code == 201, response.text
    result = response.json()
    evidence = json.loads(result["endpoints"][0]["bola_evidence"])
    assert evidence[0]["result"] == "other_account_denied"
    assert evidence[0]["owner_status"] == 200
    assert evidence[0]["other_status"] == 404
    assert not any(finding["category"] == "bola" for finding in result["results"])

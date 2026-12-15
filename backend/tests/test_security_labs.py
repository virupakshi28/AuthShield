import base64
import json
import uuid
from pathlib import Path
import re
import zlib

from starlette.requests import Request

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select

from app.db import SessionLocal
from app.models import AuditLog, FindingDetails, ScanFinding, SecurityScan, User
from app.rate_limiting import reset_rate_limit_state
from app.rate_limiting import client_ip
from app.sql_lab import engine as sql_lab_engine


def register_user(client):
    email = f"lab-{uuid.uuid4().hex}@example.com"
    password = "CorrectHorseBattery9!"
    assert client.post("/api/auth/register", json={"email": email, "password": password}).status_code == 201
    response = client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]


def alembic_config(connection):
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    config.attributes["connection"] = connection
    return config


def test_sql_injection_lab_compares_isolated_vulnerable_and_parameterized_queries(client):
    assert set(inspect(sql_lab_engine).get_table_names()) == {"sql_lab_records"}
    token = register_user(client)
    headers = {"Authorization": f"Bearer {token}"}
    payload = {"name": "Alex Example"}
    vulnerable = client.get("/api/lab/sql/vulnerable/search", params=payload, headers=headers)
    secure = client.get("/api/lab/sql/secure/search", params=payload, headers=headers)
    assert vulnerable.status_code == secure.status_code == 200
    assert vulnerable.json()["vulnerable"] is True
    assert secure.json()["vulnerable"] is False
    assert vulnerable.json()["records"] == secure.json()["records"]
    assert len(secure.json()["records"]) == 1

    injection = "unknown' OR '1'='1"
    vulnerable = client.get("/api/lab/sql/vulnerable/search", params={"name": injection}, headers=headers)
    secure = client.get("/api/lab/sql/secure/search", params={"name": injection}, headers=headers)
    assert vulnerable.status_code == secure.status_code == 200
    assert len(vulnerable.json()["records"]) == 3
    assert secure.json()["records"] == []
    assert all(record["name"].endswith(("Example", "Sample", "Demo")) for record in vulnerable.json()["records"])


def test_sql_injection_lab_routes_are_disabled_when_the_lab_flag_is_off(client, monkeypatch):
    from app.core.config import settings

    token = register_user(client)
    monkeypatch.setattr(settings, "enable_sql_injection_lab", False)
    headers = {"Authorization": f"Bearer {token}"}
    for path in ("/api/lab/sql/vulnerable/search", "/api/lab/sql/secure/search"):
        response = client.get(path, params={"name": "Alex Example"}, headers=headers)
        assert response.status_code == 404


def test_vulnerable_labs_remain_disabled_when_lab_mode_is_off(client, monkeypatch):
    from app.core.config import settings

    token = register_user(client)
    monkeypatch.setattr(settings, "lab_mode_enabled", False)
    monkeypatch.setattr(settings, "enable_vulnerable_labs", True)
    monkeypatch.setattr(settings, "enable_sql_injection_lab", True)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get(
        "/api/lab/vulnerable/resources/1",
        headers=headers,
    ).status_code == 404
    assert client.get(
        "/api/lab/sql/vulnerable/search",
        params={"name": "Alex Example"},
        headers=headers,
    ).status_code == 404


def test_trusted_proxy_identity_ignores_spoofed_forwarded_headers(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "trusted_proxy_cidrs", "172.16.0.0/12")

    direct = Request({
        "type": "http",
        "client": ("203.0.113.10", 1234),
        "headers": [(b"x-forwarded-for", b"127.0.0.1")],
    })
    assert client_ip(direct) == "203.0.113.10"

    trusted = Request({
        "type": "http",
        "client": ("172.20.0.5", 1234),
        "headers": [(b"x-forwarded-for", b"198.51.100.20, 172.20.0.5")],
    })
    assert client_ip(trusted) == "198.51.100.20"


def test_shared_redis_limiter_contract(monkeypatch):
    from app import rate_limiting

    class FakeRedis:
        def eval(self, *_args, **_kwargs):
            return [1, 3, 7, 1]

    monkeypatch.setattr(rate_limiting, "redis_limiter", FakeRedis())
    allowed, limit, retry_after, scope = rate_limiting._redis_check(
        "198.51.100.20",
        100.0,
        [("__global_api__", 120, 60), ("GET /api/rate-limit/probe", 3, 60)],
    )
    assert allowed is False
    assert limit == 3
    assert retry_after == 7
    assert scope == "__global_api__"


def test_rate_limit_returns_429_and_audits_the_exceeded_rule(client):
    token = register_user(client)
    headers = {"Authorization": f"Bearer {token}"}
    results = [client.get("/api/rate-limit/probe", headers=headers) for _ in range(4)]
    assert [response.status_code for response in results] == [200, 200, 200, 429]
    assert results[-1].headers["retry-after"].isdigit()
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditLog).where(
                AuditLog.event_type == "rate_limit.exceeded",
                AuditLog.detail.contains("GET /api/rate-limit/probe"),
            )
        )
        assert event is not None
        assert "GET /api/rate-limit/probe" in event.detail
        assert "limit=3" in event.detail


def test_parameterized_route_rate_limit_uses_openapi_template(client, monkeypatch):
    from app.core.config import settings

    token = register_user(client)
    monkeypatch.setattr(
        settings,
        "rate_limit_rules_json",
        json.dumps({
            "GET /api/lab/secure/resources/{resource_id}": {
                "limit": 1,
                "window_seconds": 60,
            },
        }),
    )
    reset_rate_limit_state()
    headers = {"Authorization": f"Bearer {token}"}

    first = client.get("/api/lab/secure/resources/999999", headers=headers)
    second = client.get("/api/lab/secure/resources/999999", headers=headers)

    assert first.status_code == 404
    assert second.status_code == 429


def test_login_attempts_are_rate_limited_per_client(client):
    email = f"missing-{uuid.uuid4().hex}@example.com"
    attempts = [
        client.post("/api/auth/login", json={"email": email, "password": "incorrect"})
        for _ in range(9)
    ]
    assert [response.status_code for response in attempts] == [401] * 8 + [429]


def test_global_excessive_request_limit_is_configurable_and_returns_429(client, monkeypatch):
    from app.core.config import settings

    token = register_user(client)
    monkeypatch.setattr(settings, "rate_limit_global_limit", 2)
    reset_rate_limit_state()
    headers = {"Authorization": f"Bearer {token}"}
    responses = [client.get("/api/auth/me", headers=headers) for _ in range(3)]
    assert [response.status_code for response in responses] == [200, 200, 429]
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditLog)
            .where(
                AuditLog.event_type == "rate_limit.exceeded",
                AuditLog.detail.contains("GET /api/auth/me"),
            )
            .order_by(AuditLog.id.desc())
        )
        assert event is not None
        assert "__global_api__" in event.detail


def test_pdf_export_contains_report_and_rejects_unknown_scan(client):
    token = register_user(client)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email.like("lab-%@example.com")).order_by(User.id.desc()))
        assert user is not None
        user.role = "admin"
        scan = SecurityScan(
            owner_id=user.id,
            target_url="http://127.0.0.1:8000",
            status="completed",
            findings_count=1,
        )
        scan.results.append(ScanFinding(
            title="Synthetic finding",
            category="testing",
            severity="high",
            confidence="high",
            endpoint="GET /synthetic",
            description="A test vulnerability description.",
            evidence="HTTP 200; synthetic evidence",
            status="confirmed",
            details=FindingDetails(
                impact="Synthetic impact statement.",
                remediation="Use a safe implementation.",
                reproduction_steps="Repeat the controlled local test.",
                request_evidence='{"method":"GET"}',
                response_evidence='{"status":200}',
            ),
        ))
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id

    headers = {"Authorization": f"Bearer {token}"}
    response = client.get(f"/api/scans/{scan_id}/report.pdf", headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"].endswith('AuthShield_Scan_1_Report.pdf"')
    assert response.content.startswith(b"%PDF-")
    assert len(response.content) > 1000
    content_streams = []
    for stream in re.findall(rb"stream\r?\n(.*?)endstream", response.content, re.DOTALL):
        try:
            content_streams.append(zlib.decompress(base64.a85decode(stream.rstrip(b"\r\n"), adobe=True)))
        except (ValueError, zlib.error):
            continue
    report_text = b"\n".join(content_streams)
    for expected in (
        b"API SECURITY",
        b"Table of Contents",
        b"Executive Summary",
        b"Scan #1",
        b"Synthetic finding",
        b"Page 1",
        b"Severity:",
        b"Confidence:",
        b"Affected endpoint:",
        b"Technical evidence:",
        b"Reproduction steps:",
        b"Impact:",
        b"Remediation:",
    ):
        assert expected in report_text
    missing = client.get("/api/scans/999999/report.pdf", headers=headers)
    assert missing.status_code == 404
    json_report = client.get(f"/api/scans/{scan_id}/report.json", headers=headers)
    assert json_report.status_code == 200
    report = json_report.json()
    assert report["scan"]["scan_number"] == 1
    assert report["report"]["confidentiality"]
    assert report["coverage"]["tested_operations"] == 0
    assert report["risk_assessment"]["cvss_scores_calculated"] is False
    assert report["ai_generation"]["status"] == "disabled"
    assert report["executive_summary"]["severity_distribution"]["high"] == 1
    assert report["executive_summary"]["overall_risk"] == "high"
    assert "prioritize remediation" in report["executive_summary"]["risk_description"]
    assert report["findings"][0]["confidence"] == "high"
    assert report["findings"][0]["details"]["remediation"] == "Use a safe implementation."


def test_initial_migration_adopts_existing_tables_and_preserves_rows():
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            User.__table__.create(connection)
            connection.execute(User.__table__.insert().values(
                email="existing@example.test",
                password_hash="existing-hash",
                role="user",
            ))
        with engine.connect() as connection:
            command.upgrade(alembic_config(connection), "head")
            preserved = connection.execute(
                select(User.__table__.c.email).where(User.__table__.c.email == "existing@example.test")
            ).scalar_one()
            assert preserved == "existing@example.test"
            tables = set(inspect(connection).get_table_names())
            assert "sql_lab_records" not in tables
            assert "alembic_version" in tables
            command.downgrade(alembic_config(connection), "base")
            preserved_after_rollback = connection.execute(
                select(User.__table__.c.email).where(User.__table__.c.email == "existing@example.test")
            ).scalar_one()
            assert preserved_after_rollback == "existing@example.test"
            assert "users" in inspect(connection).get_table_names()
            assert "sql_lab_records" not in inspect(connection).get_table_names()
    finally:
        engine.dispose()


def test_initial_migration_supports_downgrade():
    engine = create_engine("sqlite://")
    try:
        with engine.connect() as connection:
            config = alembic_config(connection)
            command.upgrade(config, "head")
            assert "users" in inspect(connection).get_table_names()
            command.downgrade(config, "base")
            tables = set(inspect(connection).get_table_names())
            assert "users" not in tables
    finally:
        engine.dispose()


def test_confidence_migration_adds_and_removes_column():
    engine = create_engine("sqlite://")
    try:
        with engine.connect() as connection:
            config = alembic_config(connection)
            command.upgrade(config, "head")
            columns = {column["name"]: column for column in inspect(connection).get_columns("scan_findings")}
            assert columns["confidence"]["nullable"] is False
            command.downgrade(config, "20261206_0001")
            assert "confidence" not in {column["name"] for column in inspect(connection).get_columns("scan_findings")}
    finally:
        engine.dispose()


def test_session_security_migration_adds_activity_and_token_version():
    engine = create_engine("sqlite://")
    try:
        with engine.connect() as connection:
            config = alembic_config(connection)
            command.upgrade(config, "head")
            columns = {
                column["name"]: column
                for column in inspect(connection).get_columns("users")
            }
            assert columns["is_active"]["nullable"] is False
            assert columns["token_version"]["nullable"] is False
            command.downgrade(config, "20261213_0002")
            downgraded = {
                column["name"]
                for column in inspect(connection).get_columns("users")
            }
            assert "is_active" not in downgraded
            assert "token_version" not in downgraded
    finally:
        engine.dispose()


def test_initial_migration_rejects_partial_initial_table_schema():
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TABLE users (id INTEGER PRIMARY KEY)"
            )
        with engine.connect() as connection:
            try:
                command.upgrade(alembic_config(connection), "20261206_0001")
                assert False, "Partial legacy schema should be rejected"
            except RuntimeError as exc:
                assert "missing initial migration columns" in str(exc)
    finally:
        engine.dispose()

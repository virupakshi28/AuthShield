from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text


PRE_OWNERSHIP_REVISION = "20261214_0003"


def migration_config(connection):
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    config.attributes["connection"] = connection
    return config


def test_scan_ownership_migration_preserves_legacy_data_without_assigning_owners():
    engine = create_engine("sqlite://")
    try:
        with engine.connect() as connection:
            config = migration_config(connection)
            command.upgrade(config, PRE_OWNERSHIP_REVISION)

            connection.execute(text("""
                INSERT INTO users (id, email, password_hash, role, created_at, is_active, token_version)
                VALUES
                    (1, 'admin@example.test', 'admin-hash', 'admin', '2026-01-01', 1, 0),
                    (2, 'moderator@example.test', 'moderator-hash', 'moderator', '2026-01-02', 1, 0)
            """))
            connection.execute(text("""
                INSERT INTO security_scans (id, target_url, status, findings_count, started_at)
                VALUES (41, 'http://127.0.0.1:8000', 'completed', 1, '2026-01-03')
            """))
            connection.execute(text("""
                INSERT INTO scan_findings (
                    id, scan_id, title, category, severity, confidence, endpoint,
                    description, evidence, status
                )
                VALUES (
                    51, 41, 'Legacy finding', 'testing', 'low', 'high', '/health',
                    'Legacy description', 'Legacy evidence', 'confirmed'
                )
            """))
            connection.execute(text("""
                INSERT INTO finding_details (
                    id, finding_id, impact, remediation, reproduction_steps,
                    request_evidence, response_evidence
                )
                VALUES (61, 51, 'Impact', 'Remediation', 'Steps', 'Request', 'Response')
            """))
            connection.execute(text("""
                INSERT INTO discovered_endpoints (
                    id, scan_id, method, path, operation_id, probe_status,
                    anonymous_status, authenticated_status, authenticated_probe_status,
                    probe_error, alternate_status, rate_limit_evidence, bola_evidence
                )
                VALUES (
                    71, 41, 'GET', '/health', 'health', 'tested',
                    200, NULL, 'not_provided', NULL, NULL, '', ''
                )
            """))
            connection.execute(text("""
                INSERT INTO scan_authorizations (
                    id, scan_id, actor_id, confirmation_note, confirmed_at
                )
                VALUES (81, 41, 2, 'Verified historical authorization', '2026-01-03')
            """))
            connection.commit()

            command.upgrade(config, "head")

            scan = connection.execute(text("""
                SELECT id, target_url, status, findings_count, owner_id
                FROM security_scans WHERE id = 41
            """)).mappings().one()
            assert dict(scan) == {
                "id": 41,
                "target_url": "http://127.0.0.1:8000",
                "status": "completed",
                "findings_count": 1,
                "owner_id": None,
            }
            assert connection.execute(text("""
                SELECT title FROM scan_findings WHERE id = 51 AND scan_id = 41
            """)).scalar_one() == "Legacy finding"
            assert connection.execute(text("""
                SELECT remediation FROM finding_details WHERE id = 61 AND finding_id = 51
            """)).scalar_one() == "Remediation"
            assert connection.execute(text("""
                SELECT path FROM discovered_endpoints WHERE id = 71 AND scan_id = 41
            """)).scalar_one() == "/health"
            assert connection.execute(text("""
                SELECT actor_id FROM scan_authorizations WHERE id = 81 AND scan_id = 41
            """)).scalar_one() == 2
            assert connection.execute(text("""
                SELECT role FROM users WHERE id = 2
            """)).scalar_one() == "moderator"

            scan_foreign_keys = inspect(connection).get_foreign_keys("security_scans")
            owner_foreign_key = next(
                foreign_key for foreign_key in scan_foreign_keys
                if foreign_key["constrained_columns"] == ["owner_id"]
            )
            assert owner_foreign_key["referred_table"] == "users"
            assert owner_foreign_key["options"]["ondelete"] == "SET NULL"
            assert "ix_security_scans_owner_id" in {
                index["name"] for index in inspect(connection).get_indexes("security_scans")
            }
    finally:
        engine.dispose()


import os

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ["JWT_SECRET"] = "authshield-test-only-secret-123456789012"
os.environ.setdefault("ENABLE_VULNERABLE_LABS", "true")
os.environ.setdefault("ENABLE_SQL_INJECTION_LAB", "true")
os.environ.setdefault("LAB_MODE_ENABLED", "true")

import pytest
from fastapi.testclient import TestClient

from app.rate_limiting import reset_rate_limit_state
from app.main import app


@pytest.fixture(autouse=True)
def clear_rate_limit_windows():
    reset_rate_limit_state()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
from app.ai_service import (
    AIConfigurationError,
    AIProviderError,
    AIResponseError,
    AIReportAssessment,
    AIServiceDisabled,
    GroundedAIResponse,
    LocalOllamaProvider,
    _sanitize_value,
    build_scan_evidence,
    configured_ai_provider,
    deterministic_report_assessment,
    generate_report_assessment,
    sanitize_ai_target_url,
    sanitize_ai_text,
    validate_local_ollama_url,
)
from app.core.config import settings


def _scan():
    return SimpleNamespace(
        id=9876,
        owner_id=42,
        target_url="http://127.0.0.1:8000",
        status="completed_with_errors",
        started_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
        authorization=SimpleNamespace(confirmation_note="Bearer private-confirmation-token"),
        endpoints=[
            SimpleNamespace(
                method="GET",
                path="/private",
                operation_id="readPrivate",
                probe_status="tested",
                anonymous_status=401,
                authenticated_status=None,
                authenticated_probe_status="not_provided",
                alternate_status=None,
                probe_error=None,
                rate_limit_evidence="",
                bola_evidence="[]",
            ),
            SimpleNamespace(
                method="POST",
                path="/private",
                operation_id="updatePrivate",
                probe_status="skipped_method",
                anonymous_status=None,
                authenticated_status=None,
                authenticated_probe_status="not_provided",
                alternate_status=None,
                probe_error=None,
                rate_limit_evidence="",
                bola_evidence="[]",
            ),
        ],
        results=[
            SimpleNamespace(
                title="Observed authentication behavior",
                category="authentication",
                severity="medium",
                confidence="high",
                status="confirmed",
                endpoint="GET /private",
                description='Authorization: Bearer secret-value',
                evidence='{"token":"private-value"}',
                details=SimpleNamespace(
                    impact="Observed impact",
                    remediation="Use server-side authorization",
                    reproduction_steps="Repeat the controlled GET request",
                ),
            ),
        ],
    )


def test_scan_evidence_is_bounded_and_excludes_database_and_authorization_data():
    evidence = build_scan_evidence(_scan(), scan_number=3)
    payload = evidence.model_dump_json()

    assert evidence.scan_number == 3
    assert evidence.discovered_operations == 2
    assert evidence.tested_operations == 1
    assert evidence.skipped_operations == 1
    assert evidence.findings_count == 1
    assert evidence.evidence_refs == {
        "scan.status",
        "scan.coverage",
        "operation-1",
        "operation-2",
        "finding-1",
    }
    assert '"id"' not in payload
    assert "owner_id" not in payload
    assert "private-confirmation-token" not in payload
    assert "secret-value" not in payload
    assert "private-value" not in payload
    assert "[REDACTED]" in payload


def test_local_ollama_url_rejects_non_loopback_and_credentialed_urls():
    assert validate_local_ollama_url("http://127.0.0.1:11434") == "http://127.0.0.1:11434"
    assert validate_local_ollama_url("http://localhost:11434/") == "http://localhost:11434"
    for url in (
        "https://127.0.0.1:11434",
        "http://192.168.1.10:11434",
        "http://localhost.evil.test:11434",
        "http://user:password@127.0.0.1:11434",
        "http://127.0.0.1:11434/api",
    ):
        with pytest.raises(AIConfigurationError):
            validate_local_ollama_url(url)


def test_ai_sanitization_redacts_header_secrets_and_legacy_target_credentials():
    assert "private-basic-token" not in sanitize_ai_text(
        "Authorization: Basic private-basic-token"
    )
    assert "private-cookie" not in sanitize_ai_text("Cookie: private-cookie")
    safe_target = sanitize_ai_target_url(
        "http://user:private-password@127.0.0.1:8000/api?api_key=private-key"
    )
    assert safe_target == "http://127.0.0.1:8000/api"
    assert "private-password" not in safe_target
    assert "private-key" not in safe_target


def test_ai_sanitization_redacts_sensitive_payload_keys_and_labeled_passwords():
    payload = _sanitize_value({
        "api_key": "private-api-key",
        "question": "My password is private-password; please explain the scan.",
    })

    encoded = json.dumps(payload)
    assert "private-api-key" not in encoded
    assert "private-password" not in encoded
    assert "please explain the scan" in encoded


def test_cloud_model_tags_are_rejected():
    with pytest.raises(AIConfigurationError, match="not a cloud model"):
        LocalOllamaProvider("http://127.0.0.1:11434", "example:cloud")


def test_local_ollama_response_is_schema_and_evidence_validated():
    captured = {}

    async def respond(request: httpx.Request):
        captured["request"] = request
        captured["body"] = json.loads(request.content)
        result = {
            "explanation": "The anonymous request received HTTP 401.",
            "evidence_refs": ["operation-1"],
            "limitations": ["Authenticated testing was not run."],
        }
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps(result)}},
        )

    provider = LocalOllamaProvider(
        "http://127.0.0.1:11434",
        "test-model",
        transport=httpx.MockTransport(respond),
    )
    evidence = build_scan_evidence(_scan(), scan_number=3)
    result = asyncio.run(provider.generate(
        "Explain scan evidence.",
        {"scan": evidence.model_dump(), "question": "What happened?"},
        GroundedAIResponse,
        evidence.evidence_refs,
    ))

    assert result.evidence_refs == ["operation-1"]
    assert captured["request"].url.path == "/api/chat"
    assert "authorization" not in captured["request"].headers
    assert captured["body"]["stream"] is False
    assert captured["body"]["options"]["temperature"] == 0
    assert "secret-value" not in captured["body"]["messages"][1]["content"]


def test_local_ollama_rejects_invalid_json_schema_and_unknown_evidence():
    responses = [
        httpx.Response(200, json={"message": {"content": "{not json"}}),
        httpx.Response(200, json={"message": {"content": json.dumps({
            "explanation": "Unsupported claim.",
            "evidence_refs": ["finding-unknown"],
            "limitations": [],
        })}}),
        httpx.Response(200, json={"message": {"content": json.dumps({
            "explanation": "",
            "evidence_refs": [],
            "limitations": [],
        })}}),
    ]

    async def respond(_request: httpx.Request):
        return responses.pop(0)

    provider = LocalOllamaProvider(
        "http://127.0.0.1:11434",
        "test-model",
        transport=httpx.MockTransport(respond),
    )
    for _ in range(3):
        with pytest.raises(AIResponseError):
            asyncio.run(provider.generate(
                "Explain scan evidence.",
                {"question": "Question"},
                GroundedAIResponse,
                {"finding-1"},
            ))


def test_local_ollama_provider_errors_are_reported_without_response_body():
    async def respond(_request: httpx.Request):
        return httpx.Response(503, text="internal endpoint detail")

    provider = LocalOllamaProvider(
        "http://127.0.0.1:11434",
        "test-model",
        transport=httpx.MockTransport(respond),
    )
    with pytest.raises(AIProviderError, match="HTTP 503") as error:
        asyncio.run(provider.generate("Explain scan evidence.", {}, GroundedAIResponse))
    assert "internal endpoint detail" not in str(error.value)


def test_zero_finding_assessment_describes_actual_coverage():
    scan = _scan()
    scan.results = []
    evidence = build_scan_evidence(scan, scan_number=3)
    assessment = deterministic_report_assessment(evidence)

    assert "did not identify a vulnerability finding" in assessment.zero_finding_assessment
    assert "1 operation(s) were tested" in assessment.zero_finding_assessment
    assert "1 were skipped" in assessment.zero_finding_assessment
    assert assessment.finding_analyses == []
    assert assessment.security_strengths[0].kind == "authentication"
    assert "not confirmation" in assessment.zero_finding_assessment


def test_report_generation_uses_deterministic_fallback_on_provider_failure():
    class UnavailableProvider:
        model = "test-model"

        async def generate(self, *_args, **_kwargs):
            raise AIProviderError("Local model unavailable.")

    evidence = build_scan_evidence(_scan(), scan_number=3)
    result = asyncio.run(generate_report_assessment(evidence, UnavailableProvider()))

    assert result.status == "fallback"
    assert result.provider == "ollama"
    assert result.model == "test-model"
    assert result.assessment.finding_analyses[0].finding_ref == "finding-1"
    assert result.detail == "Local model unavailable."


def test_report_generation_falls_back_when_strength_is_not_evidence_backed():
    class InvalidProvider:
        model = "test-model"

        async def generate(self, *_args, **_kwargs):
            data = deterministic_report_assessment(evidence).model_dump()
            data["security_strengths"].append({
                "kind": "authentication",
                "operation_ref": "operation-2",
                "title": "Invented positive observation",
                "explanation": "No response was recorded, but a control is secure.",
                "remaining_unverified": "Nothing.",
                "evidence_refs": ["operation-2"],
            })
            return AIReportAssessment.model_validate(data)

    evidence = build_scan_evidence(_scan(), scan_number=3)
    result = asyncio.run(generate_report_assessment(evidence, InvalidProvider()))

    assert result.status == "fallback"
    assert "security strength" in result.detail


def test_ai_is_disabled_by_default(monkeypatch):
    monkeypatch.setattr(settings, "ai_enabled", False)
    with pytest.raises(AIServiceDisabled, match="AI features are disabled"):
        configured_ai_provider()

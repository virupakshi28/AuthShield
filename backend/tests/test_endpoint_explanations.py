from types import SimpleNamespace

import pytest

from app.endpoint_explanations import (
    explain_authenticated_probe_status,
    explain_probe_status,
)
from app.schemas import DiscoveredEndpointResponse


@pytest.mark.parametrize(
    ("status", "path", "anonymous_status", "expected"),
    (
        (
            "skipped_method",
            "/items",
            None,
            "active probes are restricted to GET",
        ),
        (
            "skipped_probe_budget",
            "/items",
            None,
            "GET-probe budget was exhausted",
        ),
        (
            "skipped_missing_path_example",
            "/users/{user_id}/orders/{order_id}",
            None,
            "user_id, order_id",
        ),
        (
            "unreachable",
            "/items",
            None,
            "did not receive an HTTP response",
        ),
        ("tested", "/items", 401, "HTTP 401"),
        (
            "rate_limit_observed",
            "/items",
            200,
            "received HTTP 429",
        ),
        (
            "rate_limit_not_observed",
            "/items",
            200,
            "No HTTP 429 was observed",
        ),
        (
            "rate_limit_probe_incomplete",
            "/items",
            200,
            "did not complete all requests",
        ),
    ),
)
def test_probe_status_explanations_are_actionable_and_status_specific(
    status: str,
    path: str,
    anonymous_status: int | None,
    expected: str,
):
    explanation = explain_probe_status(status, path, anonymous_status)

    assert expected in explanation
    assert explanation


def test_missing_path_parameter_explanation_does_not_invent_names_or_values():
    explanation = explain_probe_status(
        "skipped_missing_path_example",
        "/items",
        None,
    )

    assert "name is not available in the stored path" in explanation
    assert "example value" not in explanation


@pytest.mark.parametrize(
    ("status", "probe_status", "http_status", "probe_error", "expected"),
    (
        (
            "not_provided",
            "tested",
            None,
            None,
            "No primary bearer token was supplied",
        ),
        (
            "completed",
            "tested",
            403,
            None,
            "completed with HTTP 403",
        ),
        (
            "failed",
            "tested",
            None,
            "Authenticated probe: Connection failed.",
            "Authenticated probe: Connection failed.",
        ),
        (
            "not_attempted",
            "unreachable",
            None,
            None,
            "because the anonymous request did not receive an HTTP response",
        ),
        (
            "not_attempted",
            "skipped_method",
            None,
            None,
            "active probes are restricted to GET",
        ),
        (
            "not_attempted",
            "skipped_probe_budget",
            None,
            None,
            "GET-probe budget was exhausted",
        ),
        (
            "not_attempted",
            "skipped_missing_path_example",
            None,
            None,
            "path parameter example or default was unavailable",
        ),
    ),
)
def test_authenticated_probe_status_explanations(
    status: str,
    probe_status: str,
    http_status: int | None,
    probe_error: str | None,
    expected: str,
):
    explanation = explain_authenticated_probe_status(
        status,
        probe_status,
        http_status,
        probe_error,
    )

    assert expected in explanation


def test_response_schema_explanations_exclude_credentials_and_headers():
    secret_token = "submitted-test-bearer-secret"
    secret_header = "sensitive-api-key-value"
    endpoint = DiscoveredEndpointResponse.model_validate(
        SimpleNamespace(
            id=1,
            method="GET",
            path="/items",
            operation_id="list_items",
            probe_status="tested",
            anonymous_status=401,
            authenticated_status=None,
            authenticated_probe_status="failed",
            probe_error="Authenticated probe: Connection failed.",
            alternate_status=None,
            rate_limit_evidence="",
            bola_evidence="[]",
            bearer_token=secret_token,
            headers={
                "Authorization": f"Bearer {secret_token}",
                "X-API-Key": secret_header,
            },
        )
    )

    output = endpoint.model_dump()
    explanations = (
        output["probe_explanation"]
        + output["authenticated_probe_explanation"]
    )
    assert secret_token not in explanations
    assert secret_header not in explanations
    assert "Authorization" not in explanations
    assert "X-API-Key" not in explanations

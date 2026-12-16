import re


_PATH_PARAMETER_PATTERN = re.compile(r"\{([^{}]+)\}")


def explain_probe_status(
    status: str,
    path: str,
    anonymous_status: int | None,
) -> str:
    if status == "skipped_method":
        return (
            "This operation was inventoried but not requested because active "
            "probes are restricted to GET. Review it with an approved, "
            "non-destructive test plan."
        )
    if status == "skipped_probe_budget":
        return (
            "This GET operation was not tested because the scan's GET-probe "
            "budget was exhausted. Narrow the API scope or prioritize this "
            "operation in a later authorized scan."
        )
    if status == "skipped_missing_path_example":
        missing_parameters = _PATH_PARAMETER_PATTERN.findall(path)
        if missing_parameters:
            names = ", ".join(missing_parameters)
            return (
                "No usable example or default was available for path "
                f"parameter(s): {names}. Add representative examples or "
                "defaults to the OpenAPI definition and rerun the scan."
            )
        return (
            "A required path parameter had no usable example or default, but "
            "its name is not available in the stored path. Add representative "
            "examples or defaults to the OpenAPI definition and rerun the scan."
        )
    if status == "unreachable":
        return (
            "The anonymous GET request did not receive an HTTP response. "
            "Confirm the target is reachable from the scanner and repeat the "
            "authorized scan."
        )
    if status == "tested":
        if anonymous_status is None:
            return (
                "The anonymous GET probe completed, but no HTTP status was "
                "recorded. Review the scan record before drawing conclusions."
            )
        return (
            f"The read-only anonymous GET probe received HTTP {anonymous_status}. "
            "A completed probe is not a comprehensive security assessment."
        )
    if status == "rate_limit_observed":
        return (
            "At least one request in the bounded rate-limit probe received "
            "HTTP 429. This is limited evidence of throttling, not proof of an "
            "effective rate limit. Review the configured limits and repeat a "
            "controlled test if needed."
        )
    if status == "rate_limit_not_observed":
        return (
            "No HTTP 429 was observed in the bounded rate-limit probe. This "
            "does not establish that rate limiting is absent; the tested "
            "request volume may have been below the configured threshold. "
            "Review the policy and use a controlled higher-volume test if "
            "authorized."
        )
    if status == "rate_limit_probe_incomplete":
        return (
            "The rate-limit probe did not complete all requests, so no "
            "conclusion can be drawn. Check reachability and repeat a "
            "controlled, authorized test."
        )
    return f"No explanation is available for probe status '{status}'."


def explain_authenticated_probe_status(
    status: str,
    probe_status: str,
    authenticated_status: int | None,
    probe_error: str | None,
) -> str:
    if status == "not_provided":
        return (
            "No primary bearer token was supplied; only anonymous testing "
            "was possible."
        )
    if status == "completed":
        if authenticated_status is None:
            return (
                "The authenticated request completed, but no HTTP status was "
                "recorded."
            )
        return (
            f"The authenticated request completed with HTTP "
            f"{authenticated_status}."
        )
    if status == "failed":
        if probe_error:
            return f"Authenticated request failed. Sanitized probe detail: {probe_error}"
        return (
            "The authenticated request failed; no sanitized probe detail was "
            "recorded."
        )
    if status == "not_attempted":
        if probe_status == "unreachable":
            return (
                "Authentication was not attempted because the anonymous "
                "request did not receive an HTTP response."
            )
        if probe_status == "skipped_method":
            return (
                "Authentication was not attempted because active probes are "
                "restricted to GET."
            )
        if probe_status == "skipped_probe_budget":
            return (
                "Authentication was not attempted because the GET-probe "
                "budget was exhausted before this endpoint was tested."
            )
        if probe_status == "skipped_missing_path_example":
            return (
                "Authentication was not attempted because a required path "
                "parameter example or default was unavailable."
            )
        if probe_status.startswith("skipped_"):
            return (
                "Authentication was not attempted because this endpoint was "
                "skipped before probing."
            )
        return (
            "Authentication was not attempted; no reason was recorded."
        )
    return (
        f"No explanation is available for authenticated probe status '{status}'."
    )

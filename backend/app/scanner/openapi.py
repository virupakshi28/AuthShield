import math
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote


HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
MAX_OPERATIONS = 50


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    operation_id: str
    security_required: bool
    expected_responses: tuple[str, ...]
    response_content: dict[str, dict[str, Any]]
    path_examples: dict[str, str]
    path_parameters: tuple[str, ...]

    def concrete_path(self, overrides: dict[str, str] | None = None) -> str | None:
        values = {**self.path_examples, **(overrides or {})}
        result = self.path
        for name in self.path_parameters:
            if name not in values:
                return None
            result = result.replace("{" + name + "}", quote(values[name], safe=""))
        return result if "{" not in result else None


def _scalar_example(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value if value.strip() else None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return str(value)
    return None


def _parameter_example(parameter: dict[str, Any], openapi_version: str) -> str | None:
    """Prefer parameter example/named examples, schema example/3.1 examples, then default."""
    candidates = [parameter.get("example")]

    named_examples = parameter.get("examples")
    if isinstance(named_examples, dict):
        candidates.extend(
            example.get("value")
            for example in named_examples.values()
            if isinstance(example, dict) and "$ref" not in example
        )

    schema = parameter.get("schema")
    if isinstance(schema, dict):
        candidates.append(schema.get("example"))
        schema_examples = schema.get("examples")
        if openapi_version.startswith("3.1.") and isinstance(schema_examples, list):
            candidates.extend(schema_examples)
        candidates.append(schema.get("default"))

    for candidate in candidates:
        value = _scalar_example(candidate)
        if value is not None:
            return value
    return None


def parse_openapi(document: dict[str, Any]) -> list[Operation]:
    if not isinstance(document, dict):
        raise ValueError("OpenAPI document must be a JSON object")
    version = document.get("openapi")
    if not isinstance(version, str) or not (version.startswith("3.0.") or version.startswith("3.1.")):
        raise ValueError("Only OpenAPI 3.0 and 3.1 JSON documents are supported")
    paths = document.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValueError("OpenAPI document must define at least one path")

    global_security = document.get("security", [])
    operations: list[Operation] = []
    for path, path_item in paths.items():
        if not isinstance(path, str) or len(path) > 500 or not path.startswith("/") or path.startswith("//") or "\\" in path or "?" in path or "#" in path:
            raise ValueError("OpenAPI document contains an invalid path")
        if not isinstance(path_item, dict):
            continue
        inherited_parameters = path_item.get("parameters", [])
        if not isinstance(inherited_parameters, list):
            inherited_parameters = []
        for method, operation in path_item.items():
            upper_method = method.upper()
            if upper_method not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            parameters = {item.get("name"): item for item in inherited_parameters if isinstance(item, dict) and item.get("in") == "path" and item.get("name")}
            own_parameters = operation.get("parameters", [])
            if isinstance(own_parameters, list):
                parameters.update({
                    item.get("name"): item
                    for item in own_parameters
                    if isinstance(item, dict) and item.get("in") == "path" and item.get("name")
                })
            path_parameters = tuple(name for name in parameters if "{" + name + "}" in path)
            path_examples = {
                name: example
                for name, parameter in parameters.items()
                if (example := _parameter_example(parameter, version)) is not None
            }
            security = operation.get("security", global_security)
            security_required = (
                isinstance(security, list)
                and bool(security)
                and all(isinstance(requirement, dict) and bool(requirement) for requirement in security)
            )
            responses = operation.get("responses", {})
            expected = tuple(str(code).upper() for code in responses) if isinstance(responses, dict) else ()
            response_content = {
                str(code).upper(): response.get("content", {})
                for code, response in responses.items()
                if isinstance(responses, dict) and isinstance(response, dict)
            } if isinstance(responses, dict) else {}
            operations.append(Operation(
                method=upper_method,
                path=path,
                operation_id=str(operation.get("operationId", ""))[:200],
                security_required=security_required,
                expected_responses=expected,
                response_content=response_content,
                path_examples=path_examples,
                path_parameters=path_parameters,
            ))
            if len(operations) > MAX_OPERATIONS:
                raise ValueError(f"OpenAPI document exceeds the {MAX_OPERATIONS}-operation scan limit")
    if not operations:
        raise ValueError("OpenAPI document contains no supported HTTP operations")
    return operations

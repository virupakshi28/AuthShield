from datetime import datetime
import json
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    computed_field,
    field_validator,
    model_validator,
)

from app.endpoint_explanations import (
    explain_authenticated_probe_status,
    explain_probe_status,
)


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def bcrypt_password_limit(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must not exceed 72 UTF-8 bytes")
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("password")
    @classmethod
    def bcrypt_password_limit(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must not exceed 72 UTF-8 bytes")
        return value


class UserResponse(BaseModel):
    id: int
    email: str
    role: str
    model_config = ConfigDict(from_attributes=True)


class AdminUserResponse(BaseModel):
    id: int
    email: str
    role: str
    is_active: bool
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class AdminUserUpdate(BaseModel):
    role: Literal["user", "admin"] | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def require_update(self):
        if self.role is None and self.is_active is None:
            raise ValueError("At least one user field must be provided")
        return self


class AuditLogResponse(BaseModel):
    id: int
    actor_id: int | None
    event_type: str
    detail: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ResourceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    secret_note: str = Field(min_length=1, max_length=2000)


class ResourceResponse(BaseModel):
    id: int
    name: str
    secret_note: str
    owner_id: int
    model_config = ConfigDict(from_attributes=True)


class SQLLabRecordResponse(BaseModel):
    id: int
    name: str
    department: str
    note: str
    model_config = ConfigDict(from_attributes=True)


class SQLLabSearchResponse(BaseModel):
    records: list[SQLLabRecordResponse]
    query_mode: str
    vulnerable: bool


class ScanRequest(BaseModel):
    target_url: str = Field(min_length=8, max_length=500)
    authorization_confirmed: bool
    authorization_note: str = Field(min_length=12, max_length=500)


class BolaTestCase(BaseModel):
    operation_path: str = Field(min_length=1, max_length=500)
    path_parameters: dict[str, str] = Field(default_factory=dict, max_length=20)
    owner_token: SecretStr = Field(min_length=1, max_length=4096)
    other_token: SecretStr = Field(min_length=1, max_length=4096)
    resource_owned_by_owner: bool
    accounts_are_distinct: bool

    @field_validator("owner_token", "other_token", mode="before")
    @classmethod
    def safe_authorization_value(cls, value: str | SecretStr) -> str | SecretStr:
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if "\r" in value or "\n" in value:
            raise ValueError("Authorization tokens cannot contain line breaks")
        return value

    @field_validator("path_parameters")
    @classmethod
    def bound_path_values(cls, values: dict[str, str]) -> dict[str, str]:
        if any(len(name) > 100 or len(value) > 256 or "\r" in value or "\n" in value for name, value in values.items()):
            raise ValueError("BOLA path parameter names and values exceed the scan limits")
        return values

    @model_validator(mode="after")
    def require_test_account_attestation(self):
        if not self.resource_owned_by_owner or not self.accounts_are_distinct:
            raise ValueError("BOLA checks require an owner-held resource and two distinct controlled accounts")
        return self


class OpenAPIScanRequest(BaseModel):
    target_url: str = Field(min_length=8, max_length=500)
    openapi_spec: dict[str, Any]
    authorization_confirmed: bool
    authorization_note: str = Field(min_length=12, max_length=500)
    bearer_token: SecretStr | None = None
    alternate_bearer_token: SecretStr | None = None
    bola_cases: list[BolaTestCase] = Field(default_factory=list, max_length=10)
    rate_limit_operation: str | None = Field(default=None, max_length=500)

    @field_validator("bearer_token", "alternate_bearer_token", mode="before")
    @classmethod
    def safe_optional_authorization_value(cls, value: str | SecretStr | None) -> str | SecretStr | None:
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if value is not None:
            if len(value) > 4096:
                raise ValueError("Authorization tokens cannot exceed 4096 characters")
            if "\r" in value or "\n" in value:
                raise ValueError("Authorization tokens cannot contain line breaks")
        return value

    @field_validator("openapi_spec")
    @classmethod
    def limit_spec_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError):
            raise ValueError("OpenAPI specification must be JSON serializable")
        if len(encoded.encode("utf-8")) > 512_000:
            raise ValueError("OpenAPI specification cannot exceed 512 KB")
        return value


class AssistantMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=1500)
    model_config = ConfigDict(extra="forbid")


class AssistantRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    explanation_style: Literal["simple", "technical"] = "simple"
    history: list[AssistantMessage] = Field(default_factory=list, max_length=12)
    model_config = ConfigDict(extra="forbid")

    @field_validator("question")
    @classmethod
    def require_nonempty_question(cls, value: str) -> str:
        question = value.strip()
        if not question:
            raise ValueError("Question must not be empty")
        return question


class FindingDetailsResponse(BaseModel):
    impact: str
    remediation: str
    reproduction_steps: str
    request_evidence: str
    response_evidence: str
    model_config = ConfigDict(from_attributes=True)


class FindingResponse(BaseModel):
    id: int
    title: str
    category: str
    severity: str
    confidence: str = "medium"
    endpoint: str
    description: str
    evidence: str
    status: str
    details: FindingDetailsResponse | None = None
    model_config = ConfigDict(from_attributes=True)


class DiscoveredEndpointResponse(BaseModel):
    id: int
    method: str
    path: str
    operation_id: str
    probe_status: str
    anonymous_status: int | None
    authenticated_status: int | None
    authenticated_probe_status: str = "not_provided"
    probe_error: str | None = None
    alternate_status: int | None
    rate_limit_evidence: str
    bola_evidence: str
    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def probe_explanation(self) -> str:
        return explain_probe_status(
            self.probe_status,
            self.path,
            self.anonymous_status,
        )

    @computed_field
    @property
    def authenticated_probe_explanation(self) -> str:
        return explain_authenticated_probe_status(
            self.authenticated_probe_status,
            self.probe_status,
            self.authenticated_status,
            self.probe_error,
        )


class ScanResponse(BaseModel):
    id: int
    scan_number: int | None = None
    target_url: str
    status: str
    findings_count: int
    started_at: datetime
    results: list[FindingResponse]
    endpoints: list[DiscoveredEndpointResponse] = Field(default_factory=list)
    model_config = ConfigDict(from_attributes=True)


class EndpointResponse(BaseModel):
    id: int
    method: str
    path: str
    model_config = ConfigDict(from_attributes=True)

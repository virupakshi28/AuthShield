
import json
from ipaddress import ip_network

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "AuthShield"
    database_url: str = "sqlite:///./authshield.db"

    # JWT_SECRET must be provided through the environment or .env file.
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    jwt_previous_secrets: str = ""
    jwt_issuer: str = "authshield"
    jwt_audience: str = "authshield-api"
    jwt_revocation_secret: str = ""

    access_token_minutes: int = 30
    scanner_timeout_seconds: float = 5.0
    ai_enabled: bool = False
    ai_base_url: str = "http://127.0.0.1:11434"
    ai_model: str = ""
    ai_timeout_seconds: float = 60.0
    ai_max_output_tokens: int = 4096

    allowed_scanner_hosts: str = "localhost,127.0.0.1,::1"
    cors_origins: str = "http://localhost:5173"

    enable_vulnerable_labs: bool = False
    enable_sql_injection_lab: bool = False
    lab_mode_enabled: bool = False

    rate_limit_global_limit: int = 120
    rate_limit_window_seconds: int = 60
    rate_limit_backend: str = "memory"
    rate_limit_redis_url: str = ""
    trusted_proxy_cidrs: str = ""
    scanner_dns_timeout_seconds: float = 2.0
    postgres_password: str | None = None

    rate_limit_rules_json: str = (
        '{"POST /api/auth/login":{"limit":8,"window_seconds":60},'
        '"POST /api/auth/register":{"limit":5,"window_seconds":60},'
        '"GET /api/rate-limit/probe":{"limit":3,"window_seconds":60},'
        '"GET /api/scans/{scan_id}/report.pdf":{"limit":20,"window_seconds":60},'
        '"GET /api/scans/{scan_id}/report.json":{"limit":20,"window_seconds":60},'
        '"POST /api/scans/{scan_id}/assistant":{"limit":10,"window_seconds":60}}'
    )

    model_config = SettingsConfigDict(
    env_file=".env",
    env_file_encoding="utf-8",
    extra="ignore",
)
    @model_validator(mode="after")
    def validate_settings(self):
        self.rate_limit_rules
        if self.rate_limit_backend not in {"memory", "redis"}:
            raise ValueError("RATE_LIMIT_BACKEND must be memory or redis")
        if self.rate_limit_backend == "redis" and not self.rate_limit_redis_url:
            raise ValueError("RATE_LIMIT_REDIS_URL is required when RATE_LIMIT_BACKEND=redis")
        if (self.enable_vulnerable_labs or self.enable_sql_injection_lab) and not self.lab_mode_enabled:
            raise ValueError("Vulnerable labs require LAB_MODE_ENABLED=true")
        if self.postgres_password:
            normalized = self.postgres_password.strip().lower()
            if len(normalized) < 16 or normalized in {
                "replace-with-a-random-password",
                "change-me",
                "password",
                "password123",
                "postgres",
            }:
                raise ValueError("POSTGRES_PASSWORD must be at least 16 characters and not a known placeholder")

        if "*" in self.cors_origin_list:
            raise ValueError(
                "CORS_ORIGINS must not contain a wildcard "
                "when credentials are enabled"
            )

        return self

    @field_validator("jwt_secret")
    @classmethod
    def require_signing_secret_length(cls, value: str) -> str:
        if len(value.encode("utf-8")) < 32:
            raise ValueError("JWT_SECRET must be at least 32 bytes")
        normalized = value.strip().lower()
        if (
            (normalized.startswith("<") and normalized.endswith(">"))
            or normalized in {
            "replace-with-a-long-random-secret",
            "change-me",
            "development-secret",
            "secret",
            "jwt-secret",
            }
        ):
            raise ValueError(
                "Replace the JWT_SECRET placeholder with a random secret"
            )

        return value

    @field_validator("jwt_previous_secrets")
    @classmethod
    def validate_previous_signing_secrets(cls, value: str) -> str:
        for secret in (item.strip() for item in value.split(",")):
            if not secret:
                continue
            normalized = secret.lower()
            if (
                len(secret.encode("utf-8")) < 32
                or (normalized.startswith("<") and normalized.endswith(">"))
                or normalized in {
                    "replace-with-a-long-random-secret",
                    "change-me",
                    "secret",
                    "jwt-secret",
                }
            ):
                raise ValueError(
                    "JWT_PREVIOUS_SECRETS entries must be at least 32 bytes and not placeholders"
                )
        return value

    @property
    def previous_jwt_secrets(self) -> tuple[str, ...]:
        return tuple(
            secret.strip()
            for secret in self.jwt_previous_secrets.split(",")
            if secret.strip() and len(secret.strip().encode("utf-8")) >= 32
        )

    @property
    def trusted_proxy_networks(self) -> tuple:
        networks = []
        for cidr in self.trusted_proxy_cidrs.split(","):
            cidr = cidr.strip()
            if not cidr:
                continue
            try:
                networks.append(ip_network(cidr, strict=False))
            except ValueError as exc:
                raise ValueError("TRUSTED_PROXY_CIDRS contains an invalid CIDR") from exc
        return tuple(networks)

    @field_validator("jwt_algorithm")
    @classmethod
    def require_supported_signing_algorithm(cls, value: str) -> str:
        if value != "HS256":
            raise ValueError("JWT_ALGORITHM must be HS256")

        return value

    @field_validator("access_token_minutes")
    @classmethod
    def bound_token_lifetime(cls, value: int) -> int:
        if value < 1 or value > 1440:
            raise ValueError(
                "ACCESS_TOKEN_MINUTES must be between 1 and 1440"
            )

        return value

    @field_validator("scanner_timeout_seconds")
    @classmethod
    def bound_scanner_timeout(cls, value: float) -> float:
        if value < 0.1 or value > 30:
            raise ValueError(
                "SCANNER_TIMEOUT_SECONDS must be between 0.1 and 30"
            )

        return value

    @field_validator("scanner_dns_timeout_seconds")
    @classmethod
    def bound_scanner_dns_timeout(cls, value: float) -> float:
        if value < 0.1 or value > 10:
            raise ValueError(
                "SCANNER_DNS_TIMEOUT_SECONDS must be between 0.1 and 10"
            )
        return value

    @field_validator("ai_timeout_seconds")
    @classmethod
    def bound_ai_timeout(cls, value: float) -> float:
        if value < 1 or value > 180:
            raise ValueError("AI_TIMEOUT_SECONDS must be between 1 and 180")
        return value

    @field_validator("ai_max_output_tokens")
    @classmethod
    def bound_ai_output_tokens(cls, value: int) -> int:
        if value < 256 or value > 12000:
            raise ValueError("AI_MAX_OUTPUT_TOKENS must be between 256 and 12000")
        return value

    @field_validator(
        "rate_limit_global_limit",
        "rate_limit_window_seconds",
    )
    @classmethod
    def positive_rate_limit_setting(cls, value: int) -> int:
        if value < 1 or value > 86400:
            raise ValueError(
                "Rate-limit settings must be between 1 and 86400"
            )

        return value

    @property
    def scanner_hosts(self) -> set[str]:
        return {
            host.strip().lower()
            for host in self.allowed_scanner_hosts.split(",")
            if host.strip()
        }

    @property
    def cors_origin_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]

    @property
    def rate_limit_rules(self) -> dict[str, dict[str, int]]:
        try:
            rules = json.loads(self.rate_limit_rules_json)

        except json.JSONDecodeError as exc:
            raise ValueError(
                "RATE_LIMIT_RULES_JSON must be valid JSON"
            ) from exc

        if not isinstance(rules, dict):
            raise ValueError(
                "RATE_LIMIT_RULES_JSON must be an object"
            )

        for endpoint, rule in rules.items():
            if (
                not isinstance(endpoint, str)
                or not isinstance(rule, dict)
                or not isinstance(rule.get("limit"), int)
                or isinstance(rule.get("limit"), bool)
                or not isinstance(rule.get("window_seconds"), int)
                or isinstance(rule.get("window_seconds"), bool)
                or rule["limit"] < 1
                or rule["limit"] > 1_000_000
                or rule["window_seconds"] < 1
                or rule["window_seconds"] > 86400
            ):
                raise ValueError(
                    "Each rate-limit rule needs a bounded positive "
                    "integer limit and window_seconds"
                )

        return rules


settings = Settings()

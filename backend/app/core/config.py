import secrets
import json

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "AuthShield"
    database_url: str = "sqlite:///./authshield.db"
    jwt_secret: str = secrets.token_urlsafe(48)
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 30
    scanner_timeout_seconds: float = 5.0
    allowed_scanner_hosts: str = "localhost,127.0.0.1,::1"
    cors_origins: str = "http://localhost:5173"
    enable_vulnerable_labs: bool = False
    enable_sql_injection_lab: bool = False
    rate_limit_global_limit: int = 120
    rate_limit_window_seconds: int = 60
    rate_limit_rules_json: str = (
        '{"POST /api/auth/login":{"limit":8,"window_seconds":60},'
        '"POST /api/auth/register":{"limit":5,"window_seconds":60},'
        '"GET /api/rate-limit/probe":{"limit":3,"window_seconds":60}}'
    )

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    @model_validator(mode="after")
    def validate_rate_limit_rules(self):
        self.rate_limit_rules
        if "*" in self.cors_origin_list:
            raise ValueError("CORS_ORIGINS must not contain a wildcard when credentials are enabled")
        return self

    @field_validator("jwt_secret")
    @classmethod
    def require_signing_secret_length(cls, value: str) -> str:
        if len(value.encode("utf-8")) < 32:
            raise ValueError("JWT_SECRET must be at least 32 bytes")
        return value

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
            raise ValueError("ACCESS_TOKEN_MINUTES must be between 1 and 1440")
        return value

    @field_validator("scanner_timeout_seconds")
    @classmethod
    def bound_scanner_timeout(cls, value: float) -> float:
        if value < 0.1 or value > 30:
            raise ValueError("SCANNER_TIMEOUT_SECONDS must be between 0.1 and 30")
        return value

    @field_validator("rate_limit_global_limit", "rate_limit_window_seconds")
    @classmethod
    def positive_rate_limit_setting(cls, value: int) -> int:
        if value < 1 or value > 86_400:
            raise ValueError("Rate-limit settings must be between 1 and 86400")
        return value

    @property
    def scanner_hosts(self) -> set[str]:
        return {host.strip().lower() for host in self.allowed_scanner_hosts.split(",") if host.strip()}

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def rate_limit_rules(self) -> dict[str, dict[str, int]]:
        try:
            rules = json.loads(self.rate_limit_rules_json)
        except json.JSONDecodeError as exc:
            raise ValueError("RATE_LIMIT_RULES_JSON must be valid JSON") from exc
        if not isinstance(rules, dict):
            raise ValueError("RATE_LIMIT_RULES_JSON must be an object")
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
                or rule["window_seconds"] > 86_400
            ):
                raise ValueError("Each rate-limit rule needs a bounded positive integer limit and window_seconds")
        return rules


settings = Settings()

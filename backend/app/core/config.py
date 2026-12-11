from functools import lru_cache
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "ThreatLens"
    app_env: str = "development"
    api_v1_prefix: str = "/api/v1"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Auth & Crypto
    jwt_secret_key: str = "change-me-dev-jwt-secret-key-min-32-chars-long"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    field_encryption_key: str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    mfa_issuer_name: str = "ThreatLens SOC"
    max_failed_login_attempts: int = 5
    lockout_minutes: int = 15

    # Rate limiting & request guards
    rate_limit_requests_per_minute: int = 180
    max_request_body_bytes: int = 5 * 1024 * 1024

    # Data Stores
    database_url: str = "sqlite:///./threatlens_local.db"
    redis_url: str = "redis://localhost:6379/0"
    enrichment_cache_ttl_seconds: int = 3600
    elasticsearch_url: str = "http://localhost:9200"
    elasticsearch_index_indicators: str = "threatlens-indicators"
    elasticsearch_index_events: str = "threatlens-events"

    # External Feed / Enrichment Keys (never logged or returned)
    otx_api_key: str = ""
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    greynoise_api_key: str = ""
    shodan_api_key: str = ""
    urlhaus_auth_key: str = ""
    threatfox_auth_key: str = ""
    malwarebazaar_auth_key: str = ""

    # High-severity WS broadcast threshold
    high_severity_threshold: int = 75
    default_ioc_ttl_days: int = 90

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_secret_length(cls, value: str) -> str:
        if len(value) < 16:
            raise ValueError("jwt_secret_key must be at least 16 characters")
        return value

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

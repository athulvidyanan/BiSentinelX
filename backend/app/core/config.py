import secrets
from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "SentinelX SIEM"
    APP_ENV: str = "development"
    DEBUG: bool = False
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000

    # JWT & Security
    SECRET_KEY: str = secrets.token_urlsafe(48)
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Demo bootstrap accounts (override via environment variables)
    ENABLE_DEMO_ACCOUNTS: bool = True
    DEMO_ADMIN_EMAIL: str = "admin@sentinelx.io"
    DEMO_ADMIN_PASSWORD: str = "SentinelAdmin!2026"
    DEMO_ANALYST_EMAIL: str = "analyst@sentinelx.io"
    DEMO_ANALYST_PASSWORD: str = "SentinelAnalyst!2026"
    DEMO_VIEWER_EMAIL: str = "viewer@sentinelx.io"
    DEMO_VIEWER_PASSWORD: str = "SentinelViewer!2026"

    # Database
    DATABASE_URL: str = "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    # Rate Limiting & Uploads
    RATE_LIMIT_PER_MINUTE: int = 180
    MAX_UPLOAD_SIZE_MB: int = 10

    # Optional Integrations
    ELASTICSEARCH_ENABLED: bool = False
    ELASTICSEARCH_URL: str = "http://localhost:9200"
    ELASTICSEARCH_INDEX: str = "sentinelx-events"
    ELASTICSEARCH_API_KEY: str = ""

    LOGSTASH_URL: str = "http://localhost:9600"

    WAZUH_ENABLED: bool = False
    WAZUH_API_URL: str = ""
    WAZUH_WEBHOOK_SECRET: str = ""

    SPLUNK_ENABLED: bool = False
    SPLUNK_HEC_URL: str = ""
    SPLUNK_HEC_TOKEN: str = ""

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""
Application settings.

All settings are read from environment variables or the `.env` file.
This keeps secrets (like SECRET_KEY) out of the source code and out of Git.

Usage anywhere in the project:
    from app.config import get_settings
    settings = get_settings()
    print(settings.database_url)
"""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# The project root folder (the folder that contains "app/").
BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Every setting the app needs, with safe defaults where possible."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CyberGuard"
    environment: str = "development"

    # Required: there is deliberately NO default, so the app refuses to start without it.
    secret_key: str = Field(..., min_length=32)

    database_url: str = f"sqlite:///{BASE_DIR / 'cyberguard.db'}"
    # A login lasts at most this long (absolute limit)...
    access_token_minutes: int = Field(120, ge=5, le=60 * 24 * 7)
    # ...and ends earlier after this many minutes without activity (report FR 3.2.1: 30 minutes).
    session_idle_minutes: int = Field(30, ge=1, le=60 * 24)
    cookie_secure: bool = False
    # The Attack Lab's practice site listens on 127.0.0.1 only, on this port.
    lab_target_port: int = Field(8080, ge=1024, le=65535)

    # Fixed values (not read from .env)
    jwt_algorithm: str = "HS256"
    access_cookie_name: str = "cg_access"
    csrf_cookie_name: str = "cg_csrf"
    csrf_header_name: str = "X-CSRF-Token"

    @field_validator("secret_key")
    @classmethod
    def secret_must_be_changed(cls, value: str) -> str:
        if value.startswith("change-me"):
            raise ValueError(
                "SECRET_KEY still has the example value. Generate a real one with: "
                'python -c "import secrets; print(secrets.token_urlsafe(48))"'
            )
        return value

    @property
    def is_development(self) -> bool:
        return self.environment.lower() == "development"


@lru_cache
def get_settings() -> Settings:
    """Load settings once and reuse them (lru_cache remembers the result)."""
    return Settings()

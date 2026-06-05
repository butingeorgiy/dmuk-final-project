from __future__ import annotations

import base64
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):

    master_key: str
    jwt_secret: str

    database_url: str = "postgresql+psycopg2://secureshare:secureshare@db:5432/secureshare"

    smtp_host: str = "smtp.yandex.ru"
    smtp_port: int = 465
    smtp_user: str = ""
    smtp_password: str = ""

    app_base_url: str = "http://localhost:8000"

    storage_dir: str = "data/encrypted"

    jwt_algorithm: str = "HS256"
    session_cookie_name: str = "session"
    session_ttl_hours: int = 12

    default_invite_ttl_hours: int = 8

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @property
    def master_key_bytes(self) -> bytes:
        raw = base64.b64decode(self.master_key)
        if len(raw) != 32:
            raise ValueError(
                f"MASTER_KEY must decode to 32 bytes, got {len(raw)} bytes"
            )
        return raw

    @property
    def base_url(self) -> str:
        return self.app_base_url.rstrip("/")

@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]

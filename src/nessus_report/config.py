from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore")

    data_dir: Path = Path("/data")
    workers: int = 4
    max_upload_mb: int = 2048
    # Required; empty here so create_app() can explain what is missing instead of a
    # pydantic "Field required" traceback.
    secret_key: str = ""
    # Tailscale/LAN is plain HTTP by default; set true behind TLS so the cookie is Secure.
    session_https_only: bool = False
    nessus_url: str | None = None
    nessus_access_key: str | None = None
    nessus_secret_key: str | None = None
    nessus_verify_tls: bool = False
    auto_delete_nessus: bool = True
    retention_days: int = 0
    tmp_ttl_days: int = 7
    # IANA time zone for timestamps shown in the web UI (stored values stay UTC).
    display_tz: str = "Asia/Jakarta"


@lru_cache
def get_settings() -> Settings:
    return Settings()

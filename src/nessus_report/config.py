from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore")

    data_dir: Path = Path("/data")
    workers: int = Field(default=4, ge=1, le=16)
    max_upload_mb: int = Field(default=2048, ge=1, le=2048)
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
    retention_days: int = Field(default=0, ge=0)
    tmp_ttl_days: int = Field(default=7, ge=1)
    # IANA time zone for timestamps shown in the web UI (stored values stay UTC).
    display_tz: str = "Asia/Jakarta"
    # Logging & reverse proxy headers.
    log_level: str = "INFO"
    log_format: str = "text"
    forwarded_allow_ips: str = "127.0.0.1"
    # Optional static seed accounts (created idempotently on initial boot when empty).
    default_admin_user: str = ""
    default_admin_password: str = ""
    default_operator_user: str = ""
    default_operator_password: str = ""
    default_viewer_user: str = ""
    default_viewer_password: str = ""
    # In-app updates (Settings > Updates). IMAGE_TAG is read by docker compose too; here it
    # only tells the app which channel it follows: latest (main), stable (releases) or a pin.
    image_tag: str = "latest"
    update_check: bool = True
    update_repo: str = "angganovryanputra/nessus-report"
    updater_url: str = "http://updater:8080"
    updater_token: str = ""
    github_token: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()

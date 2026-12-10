"""Application configuration and safety guardrails."""

from pathlib import Path

from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

# Load .env from repo root if present (without overriding existing shell env vars)
_REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_REPO_ROOT / ".env", override=False)


class Settings(BaseSettings):
    """Global settings for NetworkGrapher.

    `read_only` defaults to True and is strictly enforced across all Phase 1 drivers.
    """

    model_config = SettingsConfigDict(env_prefix="NG_", extra="ignore")

    read_only: bool = True
    sites_dir: Path = _REPO_ROOT / "sites"
    data_dir: Path = _REPO_ROOT / "data"
    frontend_dist_dir: Path = _REPO_ROOT / "frontend" / "dist"
    discovery_concurrency: int = 8
    device_timeout_seconds: int = 20
    enable_ptr_lookup: bool = True
    ptr_lookup_timeout_seconds: float = 1.5
    auto_discover_interval_minutes: int = 0
    auto_backup_interval_minutes: int = 0
    scheduled_sites: str = ""
    backup_export_dir: Path | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "networkgrapher.db"


settings = Settings()

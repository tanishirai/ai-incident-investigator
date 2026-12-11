from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")


def config_value(name: str, default: str = "") -> str:
    value = os.getenv(name)
    if value and value.strip():
        return value.strip()
    try:
        import streamlit as st
        value = st.secrets.get(name, default)
    except Exception:
        value = default
    return str(value).strip()


_CONFIG_CACHE: dict[tuple[str, str | None], tuple[float, str]] = {}


def cached_config_value(name: str, default: str = "", ttl: float = 10.0) -> str:
    """config_value for hot paths (called per event). Re-reads after `ttl` seconds or when the environment value changes."""
    key = (name, os.getenv(name))
    hit = _CONFIG_CACHE.get(key)
    now = time.monotonic()
    if hit and now - hit[0] < ttl:
        return hit[1]
    value = config_value(name, default)
    _CONFIG_CACHE[key] = (now, value)
    return value


@dataclass(frozen=True)
class Settings:
    gemini_api_key: str
    gemini_model: str
    database_url: str
    database_warning: str
    github_token: str
    max_upload_mb: int
    max_evidence_items: int
    max_packet_chars: int

    @classmethod
    def from_env(cls) -> "Settings":
        database_url = config_value("DATABASE_URL", "sqlite:///incident_investigator.db")
        database_warning = ""
        if not database_url.startswith("sqlite:///"):
            database_url = "sqlite:///incident_investigator.db"
            database_warning = "A non-SQLite database setting was ignored; this project uses SQLite."
        return cls(
            gemini_api_key=config_value("GEMINI_API_KEY"),
            gemini_model=config_value("GEMINI_MODEL", "gemini-3.8-flash"),
            database_url=database_url,
            database_warning=database_warning,
            github_token=config_value("GITHUB_TOKEN"),
            max_upload_mb=max(1, int(config_value("MAX_UPLOAD_MB", "4"))),
            max_evidence_items=max(10, int(config_value("MAX_EVIDENCE_ITEMS", "120"))),
            max_packet_chars=max(3000, int(config_value("MAX_PACKET_CHARS", "18000"))),
        )

    @property
    def database_path(self) -> Path:
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            raise ValueError("DATABASE_URL must use a local sqlite:/// path.")
        path = Path(self.database_url[len(prefix):])
        return path if path.is_absolute() else PROJECT_ROOT / path


settings = Settings.from_env()

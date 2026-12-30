"""Shared environment configuration helpers for CloudGuard AI."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Markers that identify the unfilled .env.example DATABASE_URL template.
_DATABASE_PLACEHOLDER_MARKERS = ("user:password@",)
DEFAULT_APPROVAL_TTL_HOURS = 24.0


def load_env() -> None:
    """Load ``.env`` from the project root into ``os.environ``."""
    load_dotenv(PROJECT_ROOT / ".env")


def is_valid_api_key(value: str | None) -> bool:
    """Return True only when an API key is set and not an .env.example placeholder."""
    if not value:
        return False
    stripped = value.strip()
    if not stripped or "..." in stripped or stripped.startswith("your-"):
        return False
    return True


def get_database_url() -> str | None:
    """Return a usable PostgreSQL connection string, or None for in-memory mode."""
    load_env()
    url = (os.getenv("DATABASE_URL") or "").strip()
    if not url:
        return None
    if any(marker in url for marker in _DATABASE_PLACEHOLDER_MARKERS):
        return None
    return url


def get_approval_ttl_hours() -> float:
    """Return the approval window length in hours (default 24h)."""
    load_env()
    raw = (os.getenv("APPROVAL_TTL_HOURS") or "").strip()
    if not raw:
        return DEFAULT_APPROVAL_TTL_HOURS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_APPROVAL_TTL_HOURS
    return value if value > 0 else DEFAULT_APPROVAL_TTL_HOURS

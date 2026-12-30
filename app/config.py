"""Shared environment configuration helpers for CloudGuard AI."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Markers that identify the unfilled .env.example DATABASE_URL template.
_DATABASE_PLACEHOLDER_MARKERS = ("user:password@",)
DEFAULT_APPROVAL_TTL_HOURS = 24.0
DEFAULT_DEV_API_KEY = "dev-cloudguard-key"
DEFAULT_ALLOWED_SERVICES = ("embedding-worker", "billing-sync-worker", "api-gateway")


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


def get_api_key() -> str:
    """Return the expected API key (defaults to the documented dev key)."""
    load_env()
    value = (os.getenv("CLOUDGUARD_API_KEY") or "").strip()
    return value or DEFAULT_DEV_API_KEY


def get_allowed_services() -> frozenset[str]:
    """Return the allowlist of services eligible for remediation."""
    load_env()
    raw = (os.getenv("ALLOWED_SERVICES") or "").strip()
    if not raw:
        return frozenset(DEFAULT_ALLOWED_SERVICES)
    services = frozenset(
        item.strip().lower() for item in raw.split(",") if item.strip()
    )
    return services or frozenset(DEFAULT_ALLOWED_SERVICES)


def is_service_allowed(service_name: str | None) -> bool:
    """Return True only if the service is on the remediation allowlist."""
    if not service_name:
        return False
    return service_name.strip().lower() in get_allowed_services()

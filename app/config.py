"""Shared environment configuration helpers for CloudGuard AI."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Markers that identify the unfilled .env.example DATABASE_URL template.
_DATABASE_PLACEHOLDER_MARKERS = ("user:password@",)
DEFAULT_APPROVAL_TTL_HOURS = 24.0
# How long a 'processing' claim is honored before a crashed worker's thread
# can be reclaimed. Must exceed the worst-case tool execution time.
DEFAULT_APPROVAL_LEASE_SECONDS = 60.0
DEFAULT_DEV_API_KEY = "dev-cloudguard-key"
DEFAULT_ALLOWED_SERVICES = ("embedding-worker", "billing-sync-worker", "api-gateway")
DEFAULT_RATE_LIMIT_REQUESTS = 60
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60.0
# RFC 7518 section 3.2: HMAC keys for HS256 must be at least 256 bits.
MIN_JWT_SECRET_BYTES = 32
# Minimum length for scoped agent/approver API key secrets.
MIN_SCOPED_SECRET_BYTES = 16
# Plain-http JWKS URLs are tolerated on loopback only (local IdP containers).
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_warned_jwt_secret = ""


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


def get_approval_lease_seconds() -> float:
    """Return the execution-lease length in seconds for a claimed approval."""
    load_env()
    raw = (os.getenv("APPROVAL_LEASE_SECONDS") or "").strip()
    if not raw:
        return DEFAULT_APPROVAL_LEASE_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_APPROVAL_LEASE_SECONDS
    return value if value > 0 else DEFAULT_APPROVAL_LEASE_SECONDS


def _parse_secret_mapping(raw: str, env_name: str) -> dict[str, str]:
    """Parse a ``{identity: secret}`` JSON mapping of scoped credentials.

    Entries with missing or placeholder secrets are ignored so that copying
    ``.env.example`` verbatim never activates a guessable credential.
    """
    raw = raw.strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("%s is not valid JSON; no scoped keys loaded from it.", env_name)
        return {}
    if not isinstance(data, dict):
        logger.warning("%s must be a JSON object of {identity: secret}; ignoring it.", env_name)
        return {}
    mapping: dict[str, str] = {}
    for identity, secret in data.items():
        identity = str(identity).strip()
        usable = isinstance(secret, str) and is_valid_api_key(secret)
        if identity and usable and len(secret.strip()) >= MIN_SCOPED_SECRET_BYTES:
            mapping[identity] = secret.strip()
        elif identity:
            logger.warning(
                "%s: ignoring entry '%s' because its secret is missing, a "
                "placeholder, or shorter than %d bytes.",
                env_name,
                identity,
                MIN_SCOPED_SECRET_BYTES,
            )
    return mapping


def _scoped_keys(env_name: str) -> dict[str, str]:
    load_env()
    return _parse_secret_mapping(os.getenv(env_name) or "", env_name)


def get_agent_key_mapping() -> dict[str, str]:
    """Return ``{key_id: secret}`` for agent-role credentials (CLOUDGUARD_AGENT_KEYS)."""
    return _scoped_keys("CLOUDGUARD_AGENT_KEYS")


def get_approver_key_mapping() -> dict[str, str]:
    """Return ``{approver_id: secret}`` for approver-role credentials (CLOUDGUARD_APPROVER_KEYS)."""
    return _scoped_keys("CLOUDGUARD_APPROVER_KEYS")


def get_api_key() -> str:
    """Return the legacy shared API key, or "" when it is disabled.

    With no explicit value and no scoped keys configured, the documented dev
    key stays active as the local-development fallback. As soon as any
    ``CLOUDGUARD_AGENT_KEYS`` / ``CLOUDGUARD_APPROVER_KEYS`` are configured,
    the well-known default is disabled (fail closed) unless
    ``CLOUDGUARD_API_KEY`` is set explicitly.
    """
    load_env()
    value = (os.getenv("CLOUDGUARD_API_KEY") or "").strip()
    if is_valid_api_key(value):
        return value
    if get_agent_key_mapping() or get_approver_key_mapping():
        return ""
    return DEFAULT_DEV_API_KEY


def get_jwt_secret() -> str:
    """Return the shared secret for HS* bearer JWTs ("" disables HS* tokens).

    Secrets shorter than the RFC 7518 minimum of 256 bits are rejected so a
    weak secret never silently weakens token verification.
    """
    global _warned_jwt_secret
    load_env()
    value = (os.getenv("CLOUDGUARD_JWT_SECRET") or "").strip()
    if not is_valid_api_key(value):
        return ""
    if len(value.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
        if value != _warned_jwt_secret:
            _warned_jwt_secret = value
            logger.warning(
                "CLOUDGUARD_JWT_SECRET is shorter than %d bytes; HS* bearer "
                "tokens are disabled until it is lengthened.",
                MIN_JWT_SECRET_BYTES,
            )
        return ""
    return value


def get_jwt_jwks_url() -> str:
    """Return the JWKS URL for asymmetric JWTs (https, or http on loopback)."""
    load_env()
    url = (os.getenv("CLOUDGUARD_JWT_JWKS_URL") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme == "https" or (
        parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS
    ):
        return url
    return ""


def get_jwt_issuer() -> str:
    """Return the required JWT ``iss`` ("" skips issuer validation)."""
    load_env()
    return (os.getenv("CLOUDGUARD_JWT_ISSUER") or "").strip()


def get_jwt_audience() -> str:
    """Return the required JWT ``aud`` ("" skips audience validation)."""
    load_env()
    return (os.getenv("CLOUDGUARD_JWT_AUDIENCE") or "").strip()


def get_rate_limit_requests() -> int:
    """Return the per-credential request limit per window (0 disables it)."""
    load_env()
    raw = (os.getenv("RATE_LIMIT_REQUESTS") or "").strip()
    if not raw:
        return DEFAULT_RATE_LIMIT_REQUESTS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_RATE_LIMIT_REQUESTS
    return max(0, value)


def get_rate_limit_window_seconds() -> float:
    """Return the sliding-window length in seconds for per-key rate limiting."""
    load_env()
    raw = (os.getenv("RATE_LIMIT_WINDOW_SECONDS") or "").strip()
    if not raw:
        return DEFAULT_RATE_LIMIT_WINDOW_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_RATE_LIMIT_WINDOW_SECONDS
    return value if value > 0 else DEFAULT_RATE_LIMIT_WINDOW_SECONDS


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

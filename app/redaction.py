"""Redaction of secrets and personal data before telemetry is persisted.

Alert text, service logs, and agent-supplied context are attacker-influenceable
and routinely contain credentials or personal data. ``redact_sensitive_data``
is applied at the persistence boundary so ``approval_audit_logs`` (and the eval
exports derived from it) never store them in clear.
"""

from __future__ import annotations

import ipaddress
import re

REDACTED = "[REDACTED]"

# Ordered regex passes. Specific token formats come first, then generic
# key=value secrets, then personal data.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Signed JWTs (three base64url segments).
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    # Authorization headers and any other bearer credential.
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    # AWS access key IDs (every documented prefix).
    (
        re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    # Vendor API keys and bot tokens: sk-... (OpenAI/Anthropic), Slack, GitHub, Google.
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "[REDACTED_API_KEY]"),
    # key=value / "key": value secrets in env, query-string, or JSON form; the
    # key is kept visible so the log line stays diagnosable. Values that are
    # already a redaction marker are left alone, and matching value quotes are
    # consumed so no dangling quote is left behind.
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])([\"']?)"
            r"(client[_-]?secret|private[_-]?key|access[_-]?token|auth[_-]?token|"
            r"api[_-]?key|apikey|token|password|passwd|secret)"
            r"\1(\s*[:=]\s*)([\"']?)(?!\[REDACTED)([^\s\"',;}\]]+)(?:\4)?"
        ),
        rf"\1\2\1\3{REDACTED}",
    ),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

# Candidates for IP literals: dotted-quad-ish or colon-hex-ish runs. Each
# candidate is validated with the ipaddress module, so timestamps such as
# 17:58:44 and chunk-id separators such as RUNBOOK::chunk-00 are left alone.
_IP_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z])"
)
# A dotted quad right after one of these is a version string, not an address.
_VERSION_PREFIX_RE = re.compile(r"(?i)(?:\bversion|\bver|\bv|build|release)\s*$")


def _redact_ip(match: re.Match[str]) -> str:
    candidate = match.group(0)
    if _VERSION_PREFIX_RE.search(match.string[: match.start()]):
        return candidate
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    return "[REDACTED_IP]"


def redact_sensitive_data(text: str | None) -> str:
    """Redact API keys, bearer/JWT tokens, AWS access keys, emails, and IPs.

    Returns an empty string for ``None``. Non-string input is stringified.
    """
    if text is None:
        return ""
    redacted = text if isinstance(text, str) else str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return _IP_CANDIDATE_RE.sub(_redact_ip, redacted)

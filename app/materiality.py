"""Materiality classification for runbook chunk drift.

A chunk edit is considered breaking if the document is explicitly tagged
``change_type='breaking'`` or if it changes any numeric threshold, service name,
or CLI/tool command. Otherwise it is treated as a minor typo/formatting edit.
"""

from __future__ import annotations

import re

from app.config import get_allowed_services

NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")
SERVICE_NAME_RE = re.compile(
    r"\b[a-z0-9]+(?:-[a-z0-9]+)*(?:-worker|-gateway|-service)\b"
)
BACKTICK_RE = re.compile(r"`([^`]+)`")
COMMAND_WORD_RE = re.compile(
    r"\b(?:restart_worker|[a-z][a-z0-9_]*(?:_worker|_pod|_deployment|_service)"
    r"|kubectl|helm|systemctl|docker|aws|gcloud|az)\b"
)


def extract_material_fingerprint(text: str) -> dict[str, tuple[str, ...]]:
    """Extract material runbook elements: numbers, service names, and commands."""
    lowered = (text or "").lower()
    numbers = tuple(sorted(NUMBER_RE.findall(lowered)))

    services = set(SERVICE_NAME_RE.findall(lowered))
    for service in get_allowed_services():
        if service in lowered:
            services.add(service)

    commands: set[str] = set()
    for span in BACKTICK_RE.findall(lowered):
        normalized = " ".join(span.split())
        if normalized:
            commands.add(normalized)
    for token in COMMAND_WORD_RE.findall(lowered):
        commands.add(token)

    return {
        "numbers": numbers,
        "services": tuple(sorted(services)),
        "commands": tuple(sorted(commands)),
    }


def classify_chunk_drift(
    old_content: str, new_content: str, change_type: str | None
) -> tuple[bool, str]:
    """Return (is_breaking, detail) for a changed runbook chunk."""
    if (change_type or "").strip().lower() == "breaking":
        return True, "runbook chunk is explicitly tagged change_type='breaking'"

    old_fingerprint = extract_material_fingerprint(old_content)
    new_fingerprint = extract_material_fingerprint(new_content)
    changed = [
        label
        for key, label in (
            ("numbers", "numeric thresholds"),
            ("services", "service names"),
            ("commands", "CLI/tool commands"),
        )
        if old_fingerprint[key] != new_fingerprint[key]
    ]
    if changed:
        return True, "material runbook edit changed " + ", ".join(changed)

    return (
        False,
        "minor typo/formatting edit with identical thresholds, services, and commands",
    )

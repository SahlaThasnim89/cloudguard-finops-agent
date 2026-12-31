"""Markdown runbook ingestion: frontmatter parsing, chunking, change classification."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from app.config import PROJECT_ROOT
from app.materiality import classify_chunk_drift
from app.runbooks import DEFAULT_RUNBOOKS, MAX_CHUNK_CHARS, _split_into_chunks

logger = logging.getLogger(__name__)

RUNBOOKS_DIR = PROJECT_ROOT / "runbooks"
REQUIRED_FRONTMATTER_FIELDS = (
    "runbook_id",
    "title",
    "service_tag",
    "last_verified_at",
    "max_age_days",
    "change_type",
)


@dataclass(frozen=True)
class ParsedRunbookChunk:
    """One chunk produced from a Markdown runbook."""

    runbook_id: str
    chunk_id: str
    title: str
    service_tag: str
    content: str
    last_verified_at: datetime
    max_age_days: int
    change_type: str
    content_hash: str
    version: int = 1

    def embedding_text(self) -> str:
        return f"{self.title}\nService: {self.service_tag}\n{self.content}"


@dataclass(frozen=True)
class ParsedRunbook:
    """A parsed Markdown runbook document."""

    runbook_id: str
    title: str
    service_tag: str
    last_verified_at: datetime
    max_age_days: int
    change_type: str
    chunks: tuple[ParsedRunbookChunk, ...]


@dataclass(frozen=True)
class IngestResult:
    """Outcome for one ingested chunk."""

    runbook_id: str
    chunk_id: str
    status: str  # created | unchanged | minor_update | breaking_update
    is_breaking: bool
    change_type: str
    version: int
    content_hash: str
    detail: str


def _parse_frontmatter_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    elif isinstance(value, str) and value.strip():
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    else:
        raise ValueError("last_verified_at must be an ISO-8601 date or timestamp")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_markdown_runbook(
    markdown_text: str, filename: str | None = None
) -> ParsedRunbook:
    """Parse YAML frontmatter + Markdown body into chunked runbook data."""
    label = filename or "<inline>"
    text = markdown_text.lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"{label}: missing opening YAML frontmatter delimiter '---'")

    closing_index: int | None = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            closing_index = index
            break
    if closing_index is None:
        raise ValueError(f"{label}: missing closing YAML frontmatter delimiter '---'")

    frontmatter_text = "\n".join(lines[1:closing_index])
    body = "\n".join(lines[closing_index + 1 :]).strip()
    try:
        metadata = yaml.safe_load(frontmatter_text) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"{label}: invalid YAML frontmatter: {exc}") from exc
    if not isinstance(metadata, dict):
        raise ValueError(f"{label}: YAML frontmatter must be a mapping")

    missing = [
        field
        for field in REQUIRED_FRONTMATTER_FIELDS
        if metadata.get(field) is None or str(metadata.get(field)).strip() == ""
    ]
    if missing:
        raise ValueError(
            f"{label}: missing required frontmatter fields: {', '.join(missing)}"
        )
    if not body:
        raise ValueError(f"{label}: runbook body is empty")

    runbook_id = str(metadata["runbook_id"]).strip()
    title = str(metadata["title"]).strip()
    service_tag = str(metadata["service_tag"]).strip()
    change_type = str(metadata["change_type"]).strip().lower()
    try:
        max_age_days = int(metadata["max_age_days"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}: max_age_days must be an integer") from exc
    if max_age_days <= 0:
        raise ValueError(f"{label}: max_age_days must be positive")
    last_verified_at = _parse_frontmatter_timestamp(metadata["last_verified_at"])

    chunks: list[ParsedRunbookChunk] = []
    for index, content in enumerate(_split_into_chunks(body, MAX_CHUNK_CHARS)):
        chunks.append(
            ParsedRunbookChunk(
                runbook_id=runbook_id,
                chunk_id=f"{runbook_id}::chunk-{index:02d}",
                title=title,
                service_tag=service_tag,
                content=content,
                last_verified_at=last_verified_at,
                max_age_days=max_age_days,
                change_type=change_type,
                content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            )
        )
    if not chunks:
        raise ValueError(f"{label}: no chunks produced from runbook body")

    return ParsedRunbook(
        runbook_id=runbook_id,
        title=title,
        service_tag=service_tag,
        last_verified_at=last_verified_at,
        max_age_days=max_age_days,
        change_type=change_type,
        chunks=tuple(chunks),
    )


def load_runbook_markdown_files(
    directory: Path = RUNBOOKS_DIR,
) -> list[tuple[str, str]]:
    """Return (filename, markdown_text) pairs for every Markdown runbook."""
    if not directory.is_dir():
        return []
    return [
        (path.name, path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.md"))
    ]


def load_parsed_runbook_documents(
    directory: Path = RUNBOOKS_DIR,
) -> list[ParsedRunbook]:
    """Parse all Markdown runbook files in a directory."""
    documents: list[ParsedRunbook] = []
    for filename, text in load_runbook_markdown_files(directory):
        documents.append(parse_markdown_runbook(text, filename=filename))
    return documents


def parsed_runbooks_from_defaults() -> list[ParsedRunbook]:
    """Fallback loader that converts the code-defined runbooks into parsed docs."""
    now = datetime.now(timezone.utc)
    documents: list[ParsedRunbook] = []
    for entry in DEFAULT_RUNBOOKS:
        last_verified_at = now - timedelta(days=entry.last_verified_days_ago)
        chunks = tuple(
            ParsedRunbookChunk(
                runbook_id=entry.id,
                chunk_id=f"{entry.id}::chunk-{index:02d}",
                title=entry.title,
                service_tag=entry.service_tag,
                content=content,
                last_verified_at=last_verified_at,
                max_age_days=entry.max_age_days,
                change_type=entry.change_type,
                content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            )
            for index, content in enumerate(_split_into_chunks(entry.guidance))
        )
        documents.append(
            ParsedRunbook(
                runbook_id=entry.id,
                title=entry.title,
                service_tag=entry.service_tag,
                last_verified_at=last_verified_at,
                max_age_days=entry.max_age_days,
                change_type=entry.change_type,
                chunks=chunks,
            )
        )
    return documents


def classify_ingested_chunk(
    existing_content: str | None,
    existing_version: int | None,
    new_chunk: ParsedRunbookChunk,
) -> tuple[str, bool, int, str]:
    """Classify an ingest as created/unchanged/minor_update/breaking_update."""
    if existing_content is None:
        return "created", False, 1, "new runbook chunk inserted"

    existing_hash = hashlib.sha256(existing_content.encode("utf-8")).hexdigest()
    if existing_hash == new_chunk.content_hash:
        return (
            "unchanged",
            False,
            existing_version or 1,
            "content unchanged",
        )

    breaking, detail = classify_chunk_drift(
        existing_content,
        new_chunk.content,
        new_chunk.change_type,
    )
    version = (existing_version or 1) + 1
    if breaking:
        return "breaking_update", True, version, detail
    return "minor_update", False, version, detail

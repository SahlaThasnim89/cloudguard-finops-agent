"""Runbook knowledge base: chunking, matching types, and keyword fallback."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol, Sequence

GENERIC_GUIDANCE = (
    "No exact runbook match found. Follow standard incident protocol: "
    "verify telemetry, isolate the failing service, and obtain operator approval "
    "before restarting workloads."
)

# Chunk boundary for runbook passages. Existing runbooks fit in one chunk each;
# longer runbooks are split on sentence boundaries.
MAX_CHUNK_CHARS = 500


@dataclass(frozen=True)
class Runbook:
    """A single incident runbook with freshness/version metadata."""

    id: str
    title: str
    service_tag: str
    keywords: tuple[str, ...]
    guidance: str
    version: int = 1
    max_age_days: int = 90
    change_type: str = "breaking"
    last_verified_days_ago: int = 0


DEFAULT_RUNBOOKS: tuple[Runbook, ...] = (
    Runbook(
        id="RB-429-RETRY-LOOP",
        title="AWS Bedrock / LLM API HTTP 429 Tight Retry Loop",
        service_tag="embedding-worker",
        keywords=(
            "429",
            "too many requests",
            "throttle",
            "quota",
            "retry loop",
            "backoff",
            "jitter",
            "bedrock",
            "embedding-worker",
        ),
        guidance=(
            "Runbook RB-429-RETRY-LOOP: When embedding or inference workers hit HTTP 429 "
            "Too Many Requests without exponential backoff/jitter, tight retry loops "
            "amplify token/request spend and saturate Bedrock/API quotas. "
            "Mitigation: Call `restart_worker` on the affected worker service to "
            "reschedule the pod with exponential backoff (base=2s, max=60s, jitter=true) "
            "and throttle-aware rate limiting enabled."
        ),
        version=1,
        max_age_days=90,
        last_verified_days_ago=5,
    ),
    Runbook(
        id="RB-EC2-AUTOSCALE-RUNAWAY",
        title="Runaway EC2 / Worker Autoscaling Spike",
        service_tag="billing-sync-worker",
        keywords=(
            "autoscaling",
            "scale out",
            "ec2",
            "cpu",
            "queue depth",
            "dead letter",
        ),
        guidance=(
            "Runbook RB-EC2-AUTOSCALE-RUNAWAY: Inspect dead-letter queue buildup and "
            "cap max replica count before restarting unhealthy worker tasks."
        ),
        version=1,
        max_age_days=90,
        last_verified_days_ago=10,
    ),
    Runbook(
        id="RB-OOM-CRASHLOOP",
        title="Worker OOMKilled / Memory Leak CrashLoop",
        service_tag="embedding-worker",
        keywords=(
            "oom",
            "out of memory",
            "exit code 137",
            "crashloop",
            "memory",
        ),
        guidance=(
            "Runbook RB-OOM-CRASHLOOP: Reduce batch size, verify memory limits, and "
            "restart the affected worker pod to clear leaked buffers."
        ),
        version=1,
        max_age_days=90,
        # Seeded stale runbook (> 90 days since last verification) for testing.
        last_verified_days_ago=120,
    ),
)


@dataclass(frozen=True)
class RunbookChunk:
    """One indexable passage from a runbook."""

    runbook_id: str
    chunk_id: str
    title: str
    service_tag: str
    content: str
    version: int = 1
    max_age_days: int = 90
    change_type: str = "breaking"
    last_verified_days_ago: int = 0
    content_hash: str = ""

    def embedding_text(self) -> str:
        """Text embedded for retrieval (title/service context + passage)."""
        return f"{self.title}\nService: {self.service_tag}\n{self.content}"


@dataclass(frozen=True)
class RunbookMatch:
    """Structured result of runbook retrieval including freshness metadata."""

    runbook_id: str | None
    chunk_id: str | None
    title: str
    content: str
    similarity: float | None = None
    service_tag: str | None = None
    version: int | None = None
    max_age_days: int | None = None
    change_type: str | None = None
    content_hash: str | None = None
    last_verified_at: str | None = None


NO_MATCH = RunbookMatch(
    runbook_id=None,
    chunk_id=None,
    title="",
    content=GENERIC_GUIDANCE,
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


def _split_into_chunks(text: str, max_chars: int = MAX_CHUNK_CHARS) -> list[str]:
    """Split text into sentence-aligned chunks no larger than ``max_chars``."""
    normalized = text.strip()
    if not normalized:
        return []
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(normalized) if s.strip()]
    if not sentences:
        return [normalized]

    chunks: list[str] = []
    current: list[str] = []
    current_len = 0

    def flush() -> None:
        nonlocal current, current_len
        if current:
            chunks.append(" ".join(current))
            current = []
            current_len = 0

    for sentence in sentences:
        if len(sentence) > max_chars:
            flush()
            words = sentence.split()
            piece: list[str] = []
            piece_len = 0
            for word in words:
                if piece and piece_len + 1 + len(word) > max_chars:
                    chunks.append(" ".join(piece))
                    piece = []
                    piece_len = 0
                piece.append(word)
                piece_len += len(word) + (1 if piece_len else 0)
            if piece:
                chunks.append(" ".join(piece))
            continue

        if current and current_len + 1 + len(sentence) > max_chars:
            flush()
        current.append(sentence)
        current_len += len(sentence) + (1 if current_len else 0)

    flush()
    return chunks


def build_runbook_chunks(entries: Sequence[Runbook] = DEFAULT_RUNBOOKS) -> list[RunbookChunk]:
    """Deterministically turn runbooks into stable, uniquely identified chunks."""
    chunks: list[RunbookChunk] = []
    for entry in entries:
        for index, content in enumerate(_split_into_chunks(entry.guidance)):
            chunks.append(
                RunbookChunk(
                    runbook_id=entry.id,
                    chunk_id=f"{entry.id}::chunk-{index:02d}",
                    title=entry.title,
                    service_tag=entry.service_tag,
                    content=content,
                    version=entry.version,
                    max_age_days=entry.max_age_days,
                    change_type=entry.change_type,
                    last_verified_days_ago=entry.last_verified_days_ago,
                    content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
                )
            )
    return chunks


def best_keyword_match(query: str, entries: Sequence[Runbook]) -> tuple[Runbook | None, int]:
    """Return the highest-scoring keyword match and its hit count."""
    normalized = query.lower()
    best_entry: Runbook | None = None
    best_score = 0
    for entry in entries:
        score = sum(1 for keyword in entry.keywords if keyword.lower() in normalized)
        if score > best_score:
            best_entry = entry
            best_score = score
    return best_entry, best_score


class RunbookRetriever(Protocol):
    """Interface implemented by pgvector retrieval and the keyword fallback."""

    async def retrieve(self, query: str) -> RunbookMatch: ...

    async def get_chunk(self, chunk_id: str) -> RunbookMatch | None: ...


class InMemoryRunbooks:
    """Deterministic keyword-only fallback used when DATABASE_URL is unset."""

    def __init__(self, entries: Sequence[Runbook] = DEFAULT_RUNBOOKS) -> None:
        self._entries = tuple(entries)
        self._chunks = build_runbook_chunks(self._entries)
        self._ingested: dict[str, Any] = {}

    @staticmethod
    def _match_from_chunk(chunk: RunbookChunk) -> RunbookMatch:
        last_verified_at = (
            datetime.now(timezone.utc)
            - timedelta(days=chunk.last_verified_days_ago)
        ).isoformat()
        return RunbookMatch(
            runbook_id=chunk.runbook_id,
            chunk_id=chunk.chunk_id,
            title=chunk.title,
            content=chunk.content,
            service_tag=chunk.service_tag,
            version=chunk.version,
            max_age_days=chunk.max_age_days,
            change_type=chunk.change_type,
            content_hash=chunk.content_hash,
            last_verified_at=last_verified_at,
        )

    @staticmethod
    def _match_from_ingested(chunk: Any) -> RunbookMatch:
        return RunbookMatch(
            runbook_id=chunk.runbook_id,
            chunk_id=chunk.chunk_id,
            title=chunk.title,
            content=chunk.content,
            service_tag=chunk.service_tag,
            version=chunk.version,
            max_age_days=chunk.max_age_days,
            change_type=chunk.change_type,
            content_hash=chunk.content_hash,
            last_verified_at=chunk.last_verified_at.isoformat(),
        )

    def _retrieve_ingested(self, query: str) -> RunbookMatch | None:
        if not self._ingested:
            return None
        query_tokens = {
            token
            for token in re.findall(r"[a-z0-9]+", query.lower())
            if len(token) > 3
        }
        best_chunk: Any | None = None
        best_score = 0
        for chunk in self._ingested.values():
            haystack = f"{chunk.title} {chunk.service_tag} {chunk.content}".lower()
            tokens = set(re.findall(r"[a-z0-9]+", haystack))
            score = len(query_tokens & tokens)
            if score > best_score:
                best_score = score
                best_chunk = chunk
        return self._match_from_ingested(best_chunk) if best_chunk else None

    async def ingest_runbooks(self, documents: Sequence[Any]) -> list[Any]:
        """Upsert parsed Markdown runbooks into the in-memory chunk store."""
        from dataclasses import replace

        from app.ingest import IngestResult, classify_ingested_chunk

        results: list[IngestResult] = []
        for document in documents:
            for chunk in document.chunks:
                ingested_existing = self._ingested.get(chunk.chunk_id)
                existing_content: str | None = None
                existing_version: int | None = None
                if ingested_existing is not None:
                    existing_content = ingested_existing.content
                    existing_version = ingested_existing.version
                else:
                    default_chunk = next(
                        (c for c in self._chunks if c.chunk_id == chunk.chunk_id),
                        None,
                    )
                    if default_chunk is not None:
                        existing_content = default_chunk.content
                        existing_version = default_chunk.version

                status, is_breaking, version, detail = classify_ingested_chunk(
                    existing_content, existing_version, chunk
                )
                self._ingested[chunk.chunk_id] = replace(chunk, version=version)
                results.append(
                    IngestResult(
                        runbook_id=chunk.runbook_id,
                        chunk_id=chunk.chunk_id,
                        status=status,
                        is_breaking=is_breaking,
                        change_type=chunk.change_type,
                        version=version,
                        content_hash=chunk.content_hash,
                        detail=detail,
                    )
                )
        return results

    async def retrieve(self, query: str) -> RunbookMatch:
        entry, _ = best_keyword_match(query, self._entries)
        if entry is None:
            ingested_match = self._retrieve_ingested(query)
            return ingested_match or NO_MATCH

        last_verified_at = (
            datetime.now(timezone.utc) - timedelta(days=entry.last_verified_days_ago)
        ).isoformat()
        chunks = [chunk for chunk in self._chunks if chunk.runbook_id == entry.id]
        if not chunks:
            return RunbookMatch(
                runbook_id=entry.id,
                chunk_id=None,
                title=entry.title,
                content=entry.guidance,
                service_tag=entry.service_tag,
                version=entry.version,
                max_age_days=entry.max_age_days,
                change_type=entry.change_type,
                content_hash=hashlib.sha256(
                    entry.guidance.encode("utf-8")
                ).hexdigest(),
                last_verified_at=last_verified_at,
            )

        normalized = query.lower()
        # Prefer the chunk containing the most runbook keywords; stable tie-break
        # by chunk order.
        best_index = 0
        best_hits = -1
        for index, chunk in enumerate(chunks):
            content = chunk.content.lower()
            hits = sum(1 for keyword in entry.keywords if keyword.lower() in content)
            if hits > best_hits:
                best_hits = hits
                best_index = index
        chunk = chunks[best_index]
        ingested = self._ingested.get(chunk.chunk_id)
        if ingested is not None:
            return self._match_from_ingested(ingested)
        return self._match_from_chunk(chunk)

    async def get_chunk(self, chunk_id: str) -> RunbookMatch | None:
        ingested = self._ingested.get(chunk_id)
        if ingested is not None:
            return self._match_from_ingested(ingested)
        for chunk in self._chunks:
            if chunk.chunk_id == chunk_id:
                return self._match_from_chunk(chunk)
        return None

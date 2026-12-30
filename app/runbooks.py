"""Runbook knowledge base: chunking, matching types, and keyword fallback."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol, Sequence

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
    """A single incident runbook."""

    id: str
    title: str
    service_tag: str
    keywords: tuple[str, ...]
    guidance: str


DEFAULT_RUNBOOKS: tuple[Runbook, ...] = (
    Runbook(
        id="RB-429-RETRY-LOOP",
        title="AWS Bedrock / LLM API HTTP 429 Tight Retry Loop",
        service_tag="bedrock",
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
    ),
    Runbook(
        id="RB-EC2-AUTOSCALE-RUNAWAY",
        title="Runaway EC2 / Worker Autoscaling Spike",
        service_tag="ec2",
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
    ),
    Runbook(
        id="RB-OOM-CRASHLOOP",
        title="Worker OOMKilled / Memory Leak CrashLoop",
        service_tag="kubernetes",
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

    def embedding_text(self) -> str:
        """Text embedded for retrieval (title/service context + passage)."""
        return f"{self.title}\nService: {self.service_tag}\n{self.content}"


@dataclass(frozen=True)
class RunbookMatch:
    """Structured result of runbook retrieval."""

    runbook_id: str | None
    chunk_id: str | None
    title: str
    content: str
    similarity: float | None = None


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


class InMemoryRunbooks:
    """Deterministic keyword-only fallback used when DATABASE_URL is unset."""

    def __init__(self, entries: Sequence[Runbook] = DEFAULT_RUNBOOKS) -> None:
        self._entries = tuple(entries)
        self._chunks = build_runbook_chunks(self._entries)

    async def retrieve(self, query: str) -> RunbookMatch:
        entry, _ = best_keyword_match(query, self._entries)
        if entry is None:
            return NO_MATCH
        chunks = [chunk for chunk in self._chunks if chunk.runbook_id == entry.id]
        if not chunks:
            return RunbookMatch(
                runbook_id=entry.id,
                chunk_id=None,
                title=entry.title,
                content=entry.guidance,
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
        return RunbookMatch(
            runbook_id=entry.id,
            chunk_id=chunk.chunk_id,
            title=chunk.title,
            content=chunk.content,
        )

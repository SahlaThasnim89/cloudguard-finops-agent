"""PostgreSQL + pgvector persistence layer for CloudGuard AI.

This module owns everything that touches the database when ``DATABASE_URL`` is
configured:

* the async psycopg pool and LangGraph ``AsyncPostgresSaver`` checkpointer
* the ``runbook_chunks`` table with 384-dim fastembed embeddings + HNSW index
* the immutable ``approval_audit_logs`` table

It also provides ``InMemoryApprovalAudit`` so the in-memory runtime (used only
when ``DATABASE_URL`` is unset) exposes the same audit behavior deterministically.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from app.audit_chain import (
    CHAIN_COLUMNS,
    GENESIS_HASH,
    as_utc,
    compute_decision_hash,
    compute_row_hash,
    verify_chain,
)
from app.config import get_approval_lease_seconds
from app.ingest import (
    IngestResult,
    ParsedRunbook,
    classify_ingested_chunk,
    load_parsed_runbook_documents,
    parsed_runbooks_from_defaults,
)
from app.runbooks import (
    NO_MATCH,
    RunbookMatch,
)

logger = logging.getLogger(__name__)

EMBEDDING_MODEL_NAME = "BAAI/bge-small-en-v1.5"
EMBEDDING_DIMENSION = 384

# Key of the advisory lock serializing audit inserts so the hash chain never forks.
AUDIT_CHAIN_LOCK_KEY = 0xC10D6A0D

EVAL_RECORD_KEYS = (
    "thread_id",
    "alert",
    "cost_data",
    "logs_snapshot",
    "runbook_id",
    "chunk_id",
    "runbook_passage",
    "proposed_action",
    "decision",
    "approver_id",
    "decided_at",
)

# Columns of ``approval_audit_logs`` returned by the audit read endpoints.
AUDIT_ENTRY_COLUMNS = (
    "id, thread_id, alert, cost_data, logs_snapshot, "
    "runbook_id, chunk_id, runbook_passage, root_cause, "
    "target_service, proposed_action, decision, approver_id, "
    "expires_at, execution_result, created_at, decided_at, "
    "runbook_is_stale, staleness_warning, runbook_version, "
    "runbook_content_hash, last_verified_at, drift_reason, "
    "claimed_until, prev_hash, row_hash, decision_hash"
)

_AUDIT_TIMESTAMPS = (
    "expires_at",
    "created_at",
    "decided_at",
    "last_verified_at",
    "claimed_until",
)


def _audit_entry(row: Any) -> dict[str, Any]:
    """Convert one audit row into the JSON shape shared by the audit endpoints."""
    entry = dict(row)
    for key in _AUDIT_TIMESTAMPS:
        value = entry.get(key)
        if isinstance(value, datetime):
            entry[key] = value.isoformat()
    return entry


def _vector_literal(vector: Sequence[float]) -> str:
    """Format an embedding as a pgvector text literal for casting to ::vector."""
    return "[" + ",".join(f"{float(value):.8f}" for value in vector) + "]"


class FastEmbedder:
    """Local embedding model (BAAI/bge-small-en-v1.5, 384 dims, no API keys)."""

    def __init__(self, model_name: str = EMBEDDING_MODEL_NAME) -> None:
        from fastembed import TextEmbedding

        self._model = TextEmbedding(model_name=model_name)

    def embed_query(self, query: str) -> list[float]:
        vector = next(iter(self._model.query_embed([query])))
        return [float(value) for value in vector]

    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        return [
            [float(value) for value in vector]
            for vector in self._model.passage_embed(list(texts))
        ]


def create_pool(database_url: str) -> AsyncConnectionPool:
    """Build the connection pool shared by the audit store and the checkpointer.

    Every connection is probed before it leaves the pool. Hosted Postgres closes
    idle connections when its compute suspends (Neon's auto-suspend does this
    after a few quiet minutes); without the probe, the first request after such
    a pause received a dead connection and failed with a 500.
    """
    return AsyncConnectionPool(
        conninfo=database_url,
        min_size=1,
        max_size=5,
        open=False,
        kwargs={
            "autocommit": True,
            "prepare_threshold": 0,
            "row_factory": dict_row,
        },
        check=AsyncConnectionPool.check_connection,
    )


class Database:
    """Async PostgreSQL/pgvector runtime for checkpoints, runbooks, and audit."""

    def __init__(
        self,
        pool: AsyncConnectionPool,
        checkpointer: Any,
        embedder: FastEmbedder,
    ) -> None:
        self.pool = pool
        self.checkpointer = checkpointer
        self._embedder = embedder

    @classmethod
    async def connect(cls, database_url: str) -> "Database":
        """Open the pool, initialize the checkpointer, and set up schema/seed data."""
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

        pool = create_pool(database_url)
        await pool.open(wait=True, timeout=15)
        try:
            checkpointer = AsyncPostgresSaver(pool)
            await checkpointer.setup()

            embedder = await asyncio.to_thread(FastEmbedder)
            database = cls(pool=pool, checkpointer=checkpointer, embedder=embedder)
            await database.setup_schema()
            await database.seed_runbook_chunks()
            logger.info(
                "PostgreSQL runtime ready (AsyncPostgresSaver, pgvector %s-dim, audit log).",
                EMBEDDING_DIMENSION,
            )
            return database
        except Exception:
            await pool.close()
            raise

    async def close(self) -> None:
        await self.pool.close()

    async def setup_schema(self) -> None:
        """Idempotently create pgvector tables, indexes, and audit immutability trigger."""
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
                await cur.execute(
                    f"""
                    CREATE TABLE IF NOT EXISTS runbook_chunks (
                        id BIGSERIAL PRIMARY KEY,
                        runbook_id TEXT NOT NULL,
                        chunk_id TEXT NOT NULL UNIQUE,
                        title TEXT NOT NULL,
                        service_tag TEXT NOT NULL,
                        content TEXT NOT NULL,
                        embedding vector({EMBEDDING_DIMENSION}) NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        last_verified_at TIMESTAMPTZ DEFAULT NOW(),
                        max_age_days INT DEFAULT 90,
                        version INT DEFAULT 1,
                        content_hash TEXT,
                        change_type TEXT DEFAULT 'breaking'
                    )
                    """
                )
                # Additive upgrades for existing runbook_chunks tables.
                await cur.execute(
                    "ALTER TABLE runbook_chunks ADD COLUMN IF NOT EXISTS "
                    "last_verified_at TIMESTAMPTZ DEFAULT NOW()"
                )
                await cur.execute(
                    "ALTER TABLE runbook_chunks ADD COLUMN IF NOT EXISTS "
                    "max_age_days INT DEFAULT 90"
                )
                await cur.execute(
                    "ALTER TABLE runbook_chunks ADD COLUMN IF NOT EXISTS "
                    "version INT DEFAULT 1"
                )
                await cur.execute(
                    "ALTER TABLE runbook_chunks ADD COLUMN IF NOT EXISTS "
                    "content_hash TEXT"
                )
                await cur.execute(
                    "ALTER TABLE runbook_chunks ADD COLUMN IF NOT EXISTS "
                    "change_type TEXT DEFAULT 'breaking'"
                )
                await cur.execute(
                    """
                    CREATE INDEX IF NOT EXISTS runbook_chunks_embedding_hnsw_idx
                    ON runbook_chunks USING hnsw (embedding vector_cosine_ops)
                    """
                )
                await cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS approval_audit_logs (
                        id BIGSERIAL PRIMARY KEY,
                        thread_id TEXT NOT NULL UNIQUE,
                        alert TEXT NOT NULL,
                        cost_data JSONB,
                        logs_snapshot TEXT,
                        runbook_id TEXT,
                        chunk_id TEXT,
                        runbook_passage TEXT,
                        root_cause TEXT,
                        target_service TEXT,
                        proposed_action TEXT,
                        decision TEXT NOT NULL DEFAULT 'pending'
                            CHECK (decision IN ('pending', 'processing', 'approved', 'rejected', 'expired')),
                        claimed_until TIMESTAMPTZ,
                        approver_id TEXT,
                        expires_at TIMESTAMPTZ NOT NULL,
                        execution_result TEXT,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        decided_at TIMESTAMPTZ,
                        runbook_is_stale BOOLEAN DEFAULT FALSE,
                        staleness_warning TEXT,
                        runbook_version INT,
                        runbook_content_hash TEXT,
                        last_verified_at TIMESTAMPTZ,
                        drift_reason TEXT,
                        prev_hash TEXT,
                        row_hash TEXT,
                        decision_hash TEXT
                    )
                    """
                )
                # Additive upgrades for existing approval_audit_logs tables.
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "claimed_until TIMESTAMPTZ"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "prev_hash TEXT"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "row_hash TEXT"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "decision_hash TEXT"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "runbook_is_stale BOOLEAN DEFAULT FALSE"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "staleness_warning TEXT"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "runbook_version INT"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "runbook_content_hash TEXT"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "last_verified_at TIMESTAMPTZ"
                )
                await cur.execute(
                    "ALTER TABLE approval_audit_logs ADD COLUMN IF NOT EXISTS "
                    "drift_reason TEXT"
                )
                await cur.execute(
                    "CREATE INDEX IF NOT EXISTS approval_audit_logs_decision_idx "
                    "ON approval_audit_logs (decision)"
                )
                await cur.execute(
                    """
                    CREATE OR REPLACE FUNCTION enforce_approval_audit_logs_immutability()
                    RETURNS TRIGGER AS $$
                    BEGIN
                        IF TG_OP = 'DELETE' THEN
                            RAISE EXCEPTION 'approval_audit_logs rows are immutable and cannot be deleted';
                        END IF;
                        IF OLD.decision NOT IN ('pending', 'processing') THEN
                            RAISE EXCEPTION 'approval_audit_logs row is finalized and immutable';
                        END IF;
                        -- A processing row may only move to a final decision, or stay
                        -- in processing to renew/reclaim its execution lease. Any other
                        -- change while processing (e.g. pre-writing the decision
                        -- metadata) is rejected.
                        IF NEW.id IS DISTINCT FROM OLD.id
                            OR NEW.thread_id IS DISTINCT FROM OLD.thread_id
                            OR NEW.alert IS DISTINCT FROM OLD.alert
                            OR NEW.cost_data IS DISTINCT FROM OLD.cost_data
                            OR NEW.logs_snapshot IS DISTINCT FROM OLD.logs_snapshot
                            OR NEW.runbook_id IS DISTINCT FROM OLD.runbook_id
                            OR NEW.chunk_id IS DISTINCT FROM OLD.chunk_id
                            OR NEW.runbook_passage IS DISTINCT FROM OLD.runbook_passage
                            OR NEW.root_cause IS DISTINCT FROM OLD.root_cause
                            OR NEW.target_service IS DISTINCT FROM OLD.target_service
                            OR NEW.proposed_action IS DISTINCT FROM OLD.proposed_action
                            OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
                            OR NEW.created_at IS DISTINCT FROM OLD.created_at
                            OR NEW.runbook_is_stale IS DISTINCT FROM OLD.runbook_is_stale
                            OR NEW.staleness_warning IS DISTINCT FROM OLD.staleness_warning
                            OR NEW.runbook_version IS DISTINCT FROM OLD.runbook_version
                            OR NEW.runbook_content_hash IS DISTINCT FROM OLD.runbook_content_hash
                            OR NEW.last_verified_at IS DISTINCT FROM OLD.last_verified_at
                            -- The hash chain is written once, at insert.
                            OR NEW.row_hash IS DISTINCT FROM OLD.row_hash
                            OR NEW.prev_hash IS DISTINCT FROM OLD.prev_hash
                            -- The decision hash may only be written when finalizing.
                            OR (NEW.decision_hash IS DISTINCT FROM OLD.decision_hash
                                AND NEW.decision NOT IN ('approved', 'rejected', 'expired'))
                            OR NEW.decision = 'pending'
                            OR (OLD.decision = 'pending' AND NEW.decision NOT IN ('processing', 'approved', 'rejected', 'expired'))
                            OR (OLD.decision = 'processing' AND NEW.decision NOT IN ('processing', 'approved', 'rejected', 'expired'))
                            OR (OLD.decision = 'processing' AND NEW.decision = 'processing' AND (
                                NEW.approver_id IS DISTINCT FROM OLD.approver_id
                                OR NEW.execution_result IS DISTINCT FROM OLD.execution_result
                                OR NEW.drift_reason IS DISTINCT FROM OLD.drift_reason
                                OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
                            ))
                        THEN
                            RAISE EXCEPTION 'approval_audit_logs only allows a one-time pending/processing to final decision transition';
                        END IF;
                        IF NEW.decision IN ('approved', 'rejected', 'expired') AND NEW.decided_at IS NULL THEN
                            NEW.decided_at := now();
                        END IF;
                        RETURN NEW;
                    END;
                    $$ LANGUAGE plpgsql
                    """
                )
                await cur.execute(
                    "DROP TRIGGER IF EXISTS approval_audit_logs_immutable "
                    "ON approval_audit_logs"
                )
                await cur.execute(
                    """
                    CREATE TRIGGER approval_audit_logs_immutable
                    BEFORE UPDATE OR DELETE ON approval_audit_logs
                    FOR EACH ROW EXECUTE FUNCTION enforce_approval_audit_logs_immutability()
                    """
                )
                # Upgrade the decision check constraint to include 'processing'.
                await cur.execute(
                    "ALTER TABLE approval_audit_logs "
                    "DROP CONSTRAINT IF EXISTS approval_audit_logs_decision_check"
                )
                await cur.execute(
                    """
                    ALTER TABLE approval_audit_logs
                    ADD CONSTRAINT approval_audit_logs_decision_check
                    CHECK (decision IN ('pending', 'processing', 'approved', 'rejected', 'expired'))
                    """
                )

    async def seed_runbook_chunks(self) -> None:
        """Startup loader: parse runbooks/*.md (or builtin fallback) and upsert chunks."""
        documents = load_parsed_runbook_documents()
        if not documents:
            documents = parsed_runbooks_from_defaults()
        results = await self.ingest_runbooks(documents)
        logger.info(
            "Startup runbook ingestion: %d document(s), %d chunk(s)",
            len(documents),
            len(results),
        )

    async def ingest_runbooks(
        self, documents: Sequence[ParsedRunbook]
    ) -> list[IngestResult]:
        """Classify, embed, and upsert parsed Markdown runbook chunks."""
        chunks = [chunk for document in documents for chunk in document.chunks]
        if not chunks:
            return []

        existing: dict[str, dict[str, Any]] = {}
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                for chunk in chunks:
                    await cur.execute(
                        "SELECT content, version FROM runbook_chunks WHERE chunk_id = %s",
                        (chunk.chunk_id,),
                    )
                    row = await cur.fetchone()
                    if row is not None:
                        existing[chunk.chunk_id] = row

        plan: list[tuple[Any, IngestResult, bool]] = []
        for chunk in chunks:
            row = existing.get(chunk.chunk_id)
            existing_content = row["content"] if row else None
            existing_version = row["version"] if row else None
            status, is_breaking, version, detail = classify_ingested_chunk(
                existing_content, existing_version, chunk
            )
            result = IngestResult(
                runbook_id=chunk.runbook_id,
                chunk_id=chunk.chunk_id,
                status=status,
                is_breaking=is_breaking,
                change_type=chunk.change_type,
                version=version,
                content_hash=chunk.content_hash,
                detail=detail,
            )
            needs_embedding = existing_content is None or status in {
                "minor_update",
                "breaking_update",
            }
            plan.append((chunk, result, needs_embedding))

        to_embed = [chunk for chunk, _, needs in plan if needs]
        vectors = (
            await asyncio.to_thread(
                self._embedder.embed_passages,
                [chunk.embedding_text() for chunk in to_embed],
            )
            if to_embed
            else []
        )
        vectors_by_chunk = {
            chunk.chunk_id: vector
            for chunk, vector in zip(to_embed, vectors, strict=True)
        }

        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                for chunk, result, needs_embedding in plan:
                    if needs_embedding:
                        await cur.execute(
                            """
                            INSERT INTO runbook_chunks (
                                runbook_id, chunk_id, title, service_tag, content,
                                embedding, last_verified_at, max_age_days, version,
                                content_hash, change_type
                            )
                            VALUES (%s, %s, %s, %s, %s, %s::vector, %s, %s, %s, %s, %s)
                            ON CONFLICT (chunk_id) DO UPDATE SET
                                runbook_id = EXCLUDED.runbook_id,
                                title = EXCLUDED.title,
                                service_tag = EXCLUDED.service_tag,
                                content = EXCLUDED.content,
                                embedding = EXCLUDED.embedding,
                                last_verified_at = EXCLUDED.last_verified_at,
                                max_age_days = EXCLUDED.max_age_days,
                                version = EXCLUDED.version,
                                content_hash = EXCLUDED.content_hash,
                                change_type = EXCLUDED.change_type
                            """,
                            (
                                chunk.runbook_id,
                                chunk.chunk_id,
                                chunk.title,
                                chunk.service_tag,
                                chunk.content,
                                _vector_literal(vectors_by_chunk[chunk.chunk_id]),
                                chunk.last_verified_at,
                                chunk.max_age_days,
                                result.version,
                                chunk.content_hash,
                                chunk.change_type,
                            ),
                        )
                    else:
                        await cur.execute(
                            """
                            UPDATE runbook_chunks
                            SET runbook_id = %s,
                                title = %s,
                                service_tag = %s,
                                last_verified_at = %s,
                                max_age_days = %s,
                                change_type = %s,
                                content_hash = %s
                            WHERE chunk_id = %s
                            """,
                            (
                                chunk.runbook_id,
                                chunk.title,
                                chunk.service_tag,
                                chunk.last_verified_at,
                                chunk.max_age_days,
                                chunk.change_type,
                                chunk.content_hash,
                                chunk.chunk_id,
                            ),
                        )

        logger.info(
            "Ingested %d runbook chunk(s) across %d document(s).",
            len(plan),
            len(documents),
        )
        return [result for _, result, _ in plan]

    async def retrieve(self, query: str) -> RunbookMatch:
        """Return the nearest runbook chunk by pgvector cosine similarity."""
        query_vector = await asyncio.to_thread(self._embedder.embed_query, query)
        vector_literal = _vector_literal(query_vector)
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT runbook_id, chunk_id, title, content, service_tag,
                           version, max_age_days, change_type, content_hash,
                           last_verified_at,
                           1 - (embedding <=> %s::vector) AS similarity
                    FROM runbook_chunks
                    ORDER BY embedding <=> %s::vector
                    LIMIT 1
                    """,
                    (vector_literal, vector_literal),
                )
                row = await cur.fetchone()

        if row is None:
            return NO_MATCH

        similarity = float(row["similarity"])
        last_verified_at = row["last_verified_at"]
        if isinstance(last_verified_at, datetime):
            last_verified_at = last_verified_at.isoformat()
        logger.info(
            "Runbook match: %s / %s (cosine similarity %.3f)",
            row["runbook_id"],
            row["chunk_id"],
            similarity,
        )
        return RunbookMatch(
            runbook_id=row["runbook_id"],
            chunk_id=row["chunk_id"],
            title=row["title"],
            content=row["content"],
            similarity=similarity,
            service_tag=row["service_tag"],
            version=row["version"],
            max_age_days=row["max_age_days"],
            change_type=row["change_type"],
            content_hash=row["content_hash"],
            last_verified_at=last_verified_at,
        )

    async def get_chunk(self, chunk_id: str) -> RunbookMatch | None:
        """Fetch the current state of a specific runbook chunk by its chunk_id."""
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT runbook_id, chunk_id, title, content, service_tag,
                           version, max_age_days, change_type, content_hash,
                           last_verified_at
                    FROM runbook_chunks
                    WHERE chunk_id = %s
                    """,
                    (chunk_id,),
                )
                row = await cur.fetchone()
        if row is None:
            return None
        last_verified_at = row["last_verified_at"]
        if isinstance(last_verified_at, datetime):
            last_verified_at = last_verified_at.isoformat()
        return RunbookMatch(
            runbook_id=row["runbook_id"],
            chunk_id=row["chunk_id"],
            title=row["title"],
            content=row["content"],
            service_tag=row["service_tag"],
            version=row["version"],
            max_age_days=row["max_age_days"],
            change_type=row["change_type"],
            content_hash=row["content_hash"],
            last_verified_at=last_verified_at,
        )

    async def record_pending(
        self,
        *,
        thread_id: str,
        alert: str,
        cost_data: dict[str, Any] | None,
        logs_snapshot: str | None,
        runbook_id: str | None,
        chunk_id: str | None,
        runbook_passage: str | None,
        root_cause: str | None,
        target_service: str | None,
        proposed_action: str | None,
        expires_at: str,
        runbook_is_stale: bool = False,
        staleness_warning: str | None = None,
        runbook_version: int | None = None,
        runbook_content_hash: str | None = None,
        last_verified_at: str | None = None,
    ) -> bool:
        """Insert a pending audit row at the head of the hash chain.

        Idempotent because the graph node reruns on resume. The insert runs in
        a transaction holding an advisory lock, so concurrent approvals chain
        in one gap-free order rather than forking.
        """
        cost_json = json.dumps(cost_data) if cost_data is not None else None
        created_at = datetime.now(timezone.utc)
        expires_dt = as_utc(expires_at)
        verified_dt = as_utc(last_verified_at) if last_verified_at else None
        async with self.pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute(
                        "SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,)
                    )
                    await cur.execute(
                        """
                        SELECT row_hash FROM approval_audit_logs
                        WHERE row_hash IS NOT NULL
                        ORDER BY id DESC LIMIT 1
                        """
                    )
                    head = await cur.fetchone()
                    prev_hash = head["row_hash"] if head else GENESIS_HASH
                    row_hash = compute_row_hash(
                        {
                            "thread_id": thread_id,
                            "alert": alert,
                            "cost_data": cost_data,
                            "logs_snapshot": logs_snapshot,
                            "runbook_id": runbook_id,
                            "chunk_id": chunk_id,
                            "runbook_passage": runbook_passage,
                            "root_cause": root_cause,
                            "target_service": target_service,
                            "proposed_action": proposed_action,
                            "expires_at": expires_dt,
                            "created_at": created_at,
                            "runbook_is_stale": bool(runbook_is_stale),
                            "staleness_warning": staleness_warning,
                            "runbook_version": runbook_version,
                            "runbook_content_hash": runbook_content_hash,
                            "last_verified_at": verified_dt,
                        },
                        prev_hash,
                    )
                    await cur.execute(
                        """
                        INSERT INTO approval_audit_logs (
                            thread_id, alert, cost_data, logs_snapshot, runbook_id,
                            chunk_id, runbook_passage, root_cause, target_service,
                            proposed_action, decision, expires_at,
                            runbook_is_stale, staleness_warning, runbook_version,
                            runbook_content_hash, last_verified_at, created_at,
                            prev_hash, row_hash
                        )
                        VALUES (
                            %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s,
                            'pending', %s::timestamptz,
                            %s, %s, %s, %s, %s::timestamptz, %s::timestamptz,
                            %s, %s
                        )
                        ON CONFLICT (thread_id) DO NOTHING
                        RETURNING id
                        """,
                        (
                            thread_id,
                            alert,
                            cost_json,
                            logs_snapshot,
                            runbook_id,
                            chunk_id,
                            runbook_passage,
                            root_cause,
                            target_service,
                            proposed_action,
                            expires_dt,
                            bool(runbook_is_stale),
                            staleness_warning,
                            runbook_version,
                            runbook_content_hash,
                            verified_dt,
                            created_at,
                            prev_hash,
                            row_hash,
                        ),
                    )
                    return await cur.fetchone() is not None

    async def claim_approval(self, thread_id: str) -> bool:
        """Atomically claim an approval under a time-boxed execution lease.

        A ``pending`` row, or a ``processing`` row whose lease has expired
        (its worker stopped mid-execution), can be claimed; exactly one
        concurrent caller wins. The immutability trigger permits this because
        ``processing -> processing`` only touches ``claimed_until``.
        """
        lease_seconds = get_approval_lease_seconds()
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE approval_audit_logs
                    SET decision = 'processing',
                        claimed_until = now() + (%s * INTERVAL '1 second')
                    WHERE thread_id = %s
                      AND (decision = 'pending'
                           OR (decision = 'processing' AND claimed_until < now()))
                    RETURNING id
                    """,
                    (lease_seconds, thread_id),
                )
                return await cur.fetchone() is not None

    async def renew_lease(self, thread_id: str) -> bool:
        """Extend the execution lease of a claim that is still progressing."""
        lease_seconds = get_approval_lease_seconds()
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE approval_audit_logs
                    SET claimed_until = now() + (%s * INTERVAL '1 second')
                    WHERE thread_id = %s AND decision = 'processing'
                    RETURNING id
                    """,
                    (lease_seconds, thread_id),
                )
                return await cur.fetchone() is not None

    async def record_decision(
        self,
        *,
        thread_id: str,
        decision: str,
        approver_id: str,
        execution_result: str | None,
        drift_reason: str | None = None,
    ) -> bool:
        """Finalize a claimed/pending audit row exactly once, sealing it with a decision hash.

        Returns True if updated.
        """
        if decision not in {"approved", "rejected", "expired"}:
            raise ValueError(f"Unsupported audit decision: {decision!r}")
        decided_at = datetime.now(timezone.utc)
        async with self.pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        SELECT row_hash FROM approval_audit_logs
                        WHERE thread_id = %s AND decision IN ('processing', 'pending')
                        FOR UPDATE
                        """,
                        (thread_id,),
                    )
                    row = await cur.fetchone()
                    if row is None:
                        return False
                    decision_hash = compute_decision_hash(
                        {
                            "row_hash": row["row_hash"],
                            "decision": decision,
                            "approver_id": approver_id,
                            "execution_result": execution_result,
                            "drift_reason": drift_reason,
                            "decided_at": decided_at,
                        }
                    )
                    await cur.execute(
                        """
                        UPDATE approval_audit_logs
                        SET decision = %s,
                            approver_id = %s,
                            execution_result = %s,
                            drift_reason = %s,
                            decided_at = %s,
                            decision_hash = %s
                        WHERE thread_id = %s
                          AND decision IN ('processing', 'pending')
                        """,
                        (
                            decision,
                            approver_id,
                            execution_result,
                            drift_reason,
                            decided_at,
                            decision_hash,
                            thread_id,
                        ),
                    )
                    return cur.rowcount > 0

    async def get_approval(self, thread_id: str) -> dict[str, Any] | None:
        """Fetch the approval audit record for a thread."""
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    f"SELECT {AUDIT_ENTRY_COLUMNS} FROM approval_audit_logs "
                    "WHERE thread_id = %s",
                    (thread_id,),
                )
                row = await cur.fetchone()
        return _audit_entry(row) if row is not None else None

    async def list_approvals(
        self, decision: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        """List audit records newest first, optionally filtered by decision."""
        query = f"SELECT {AUDIT_ENTRY_COLUMNS} FROM approval_audit_logs"
        params: list[Any] = []
        if decision:
            query += " WHERE decision = %s"
            params.append(decision)
        query += " ORDER BY id DESC LIMIT %s"
        params.append(limit)
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(query, params)
                rows = await cur.fetchall()
        return [_audit_entry(row) for row in rows]

    async def chain_rows(self) -> list[dict[str, Any]]:
        """Load the hashed columns of every audit row in insertion order."""
        columns = ", ".join(CHAIN_COLUMNS)
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    f"SELECT {columns} FROM approval_audit_logs ORDER BY id ASC"
                )
                rows = await cur.fetchall()
        return [dict(row) for row in rows]

    async def verify_chain(self) -> dict[str, Any]:
        """Verify row hashes, chain links, and decision hashes of the audit log."""
        return verify_chain(await self.chain_rows())

    async def list_eval_records(self) -> list[dict[str, Any]]:
        """Return completed approved/rejected rows formatted for golden eval export."""
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT thread_id, alert, cost_data, logs_snapshot,
                           runbook_id, chunk_id, runbook_passage, proposed_action,
                           decision, approver_id, decided_at
                    FROM approval_audit_logs
                    WHERE decision IN ('approved', 'rejected')
                    ORDER BY id ASC
                    """
                )
                rows = await cur.fetchall()
        records: list[dict[str, Any]] = []
        for row in rows:
            record = {key: row.get(key) for key in EVAL_RECORD_KEYS}
            decided_at = record.get("decided_at")
            if isinstance(decided_at, datetime):
                record["decided_at"] = decided_at.isoformat()
            records.append(record)
        return records


class InMemoryApprovalAudit:
    """Deterministic in-memory audit fallback when DATABASE_URL is unset."""

    def __init__(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def record_pending(
        self,
        *,
        thread_id: str,
        alert: str,
        cost_data: dict[str, Any] | None,
        logs_snapshot: str | None,
        runbook_id: str | None,
        chunk_id: str | None,
        runbook_passage: str | None,
        root_cause: str | None,
        target_service: str | None,
        proposed_action: str | None,
        expires_at: str,
        runbook_is_stale: bool = False,
        staleness_warning: str | None = None,
        runbook_version: int | None = None,
        runbook_content_hash: str | None = None,
        last_verified_at: str | None = None,
    ) -> bool:
        """Insert a pending audit row at the head of the hash chain (idempotent)."""
        async with self._lock:
            if thread_id in self._rows:
                return False
            row: dict[str, Any] = {
                "id": len(self._rows) + 1,
                "thread_id": thread_id,
                "alert": alert,
                "cost_data": cost_data,
                "logs_snapshot": logs_snapshot,
                "runbook_id": runbook_id,
                "chunk_id": chunk_id,
                "runbook_passage": runbook_passage,
                "root_cause": root_cause,
                "target_service": target_service,
                "proposed_action": proposed_action,
                "decision": "pending",
                "claimed_until": None,
                "approver_id": None,
                "expires_at": expires_at,
                "execution_result": None,
                "created_at": self._utcnow().isoformat(),
                "decided_at": None,
                "runbook_is_stale": bool(runbook_is_stale),
                "staleness_warning": staleness_warning,
                "runbook_version": runbook_version,
                "runbook_content_hash": runbook_content_hash,
                "last_verified_at": last_verified_at,
                "drift_reason": None,
            }
            hashed = [other for other in self._rows.values() if other.get("row_hash")]
            head = max(hashed, key=lambda other: other["id"], default=None)
            row["prev_hash"] = head["row_hash"] if head else GENESIS_HASH
            row["row_hash"] = compute_row_hash(row, row["prev_hash"])
            row["decision_hash"] = None
            self._rows[thread_id] = row
            return True

    @staticmethod
    def _utcnow() -> datetime:
        """Current UTC time; patched in tests to expire leases deterministically."""
        return datetime.now(timezone.utc)

    def _lease_expiry(self) -> datetime:
        return self._utcnow() + timedelta(seconds=get_approval_lease_seconds())

    def _claimable(self, row: dict[str, Any]) -> bool:
        """Mirror the SQL claim predicate: pending, or processing with an expired lease."""
        if row["decision"] == "pending":
            return True
        if row["decision"] != "processing":
            return False
        claimed_until = row.get("claimed_until")
        if not claimed_until:
            return True
        return datetime.fromisoformat(claimed_until) <= self._utcnow()

    async def claim_approval(self, thread_id: str) -> bool:
        """Equivalent to the SQL atomic lease claim, guarded by an asyncio.Lock."""
        async with self._lock:
            row = self._rows.get(thread_id)
            if row is None or not self._claimable(row):
                return False
            row["decision"] = "processing"
            row["claimed_until"] = self._lease_expiry().isoformat()
            return True

    async def renew_lease(self, thread_id: str) -> bool:
        """Extend the lease of a processing row, mirroring the SQL renewal."""
        async with self._lock:
            row = self._rows.get(thread_id)
            if row is None or row["decision"] != "processing":
                return False
            row["claimed_until"] = self._lease_expiry().isoformat()
            return True

    async def record_decision(
        self,
        *,
        thread_id: str,
        decision: str,
        approver_id: str,
        execution_result: str | None,
        drift_reason: str | None = None,
    ) -> bool:
        if decision not in {"approved", "rejected", "expired"}:
            raise ValueError(f"Unsupported audit decision: {decision!r}")
        async with self._lock:
            row = self._rows.get(thread_id)
            if row is None or row["decision"] not in {"pending", "processing"}:
                return False
            row["decision"] = decision
            row["approver_id"] = approver_id
            row["execution_result"] = execution_result
            row["drift_reason"] = drift_reason
            row["decided_at"] = self._utcnow().isoformat()
            row["decision_hash"] = compute_decision_hash(row)
            return True

    async def verify_chain(self) -> dict[str, Any]:
        """Verify the in-memory audit hash chain."""
        return verify_chain(self._rows.values())

    async def get_approval(self, thread_id: str) -> dict[str, Any] | None:
        row = self._rows.get(thread_id)
        return dict(row) if row is not None else None

    async def list_approvals(
        self, decision: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        """List audit records newest first, mirroring the SQL ordering."""
        rows = sorted(self._rows.values(), key=lambda row: row["id"], reverse=True)
        if decision:
            rows = [row for row in rows if row["decision"] == decision]
        return [dict(row) for row in rows[:limit]]

    async def list_eval_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for row in self._rows.values():
            if row["decision"] not in {"approved", "rejected"}:
                continue
            records.append({key: row.get(key) for key in EVAL_RECORD_KEYS})
        return records

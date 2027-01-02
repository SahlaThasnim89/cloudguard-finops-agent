"""Integration tests against a real PostgreSQL + pgvector instance.

These exercise what the in-memory unit tests cannot: the pgvector extension and
HNSW index, Markdown runbook upserts with cosine retrieval, real
``AsyncPostgresSaver`` checkpoints, the atomic claim/lease SQL, and the audit
immutability trigger.

They run only when a database is configured, and never touch existing tables:

* ``TEST_DATABASE_URL`` is preferred; otherwise ``DATABASE_URL`` is used (so a
  developer's ``.env`` is picked up automatically). With neither set, the whole
  module is skipped.
* Every session gets a throwaway schema. The connection string is rewritten
  with ``options=-c search_path=<schema>,public`` so every table, trigger, and
  checkpoint the app creates lands in that schema, which is dropped on exit.
  Existing ``public`` tables are never read or written.

Point the URL at a disposable database in CI (the ``pgvector/pgvector:pg16``
service container). For Neon, either the pooled or direct endpoint works.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
import uuid
from collections.abc import AsyncIterator, Coroutine, Iterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from langgraph.types import Command
from psycopg.conninfo import make_conninfo
from psycopg.rows import tuple_row

from app.agent import compute_expires_at
from app.audit_chain import GENESIS_HASH, as_utc
from app.config import get_approval_lease_seconds, get_database_url, load_env
from app.ingest import parse_markdown_runbook
from app.runtime import create_runtime

load_env()
_DATABASE_URL = (os.getenv("TEST_DATABASE_URL") or "").strip() or get_database_url()
if not _DATABASE_URL:
    pytest.skip(
        "TEST_DATABASE_URL / DATABASE_URL not set; skipping PostgreSQL integration tests",
        allow_module_level=True,
    )

import app.agent as agent_module  # noqa: E402
import app.main as main_module  # noqa: E402
from tests.fakes import default_mcp_state, fake_tool_set  # noqa: E402

SELECT_TIMEOUT_SECONDS = 180

IMMUTABLE_COLUMN_SQL = {
    "alert": "UPDATE approval_audit_logs SET alert = 'tampered' WHERE thread_id = %s",
    "runbook_passage": (
        "UPDATE approval_audit_logs SET runbook_passage = 'tampered' WHERE thread_id = %s"
    ),
    "runbook_content_hash": (
        "UPDATE approval_audit_logs SET runbook_content_hash = '0' WHERE thread_id = %s"
    ),
}

UPSERT_RUNBOOK_BODY = (
    "Runbook RB-ITEST-UPSERT: When the zebra quantum flux capacitor overheats, "
    "call `restart_worker` with base=2s, max=60s, and jitter=true. "
    "Escalate to the platform on-call if the capacitor stays hot."
)


def _run(
    loop: asyncio.AbstractEventLoop,
    coro: Coroutine[Any, Any, Any],
    timeout: float = SELECT_TIMEOUT_SECONDS,
) -> Any:
    """Execute ``coro`` on the long-lived selector loop from a worker thread."""
    return asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=timeout)


@pytest.fixture(scope="session")
def loop() -> Iterator[asyncio.AbstractEventLoop]:
    """A long-lived SelectorEventLoop (psycopg async is incompatible with Proactor)."""
    selector_loop = asyncio.SelectorEventLoop()
    thread = threading.Thread(
        target=selector_loop.run_forever, name="postgres-itest-loop", daemon=True
    )
    thread.start()
    try:
        yield selector_loop
    finally:
        selector_loop.call_soon_threadsafe(selector_loop.stop)
        thread.join(timeout=10)
        selector_loop.close()


@pytest.fixture(scope="session")
def schema_url() -> Iterator[str]:
    """A connection string scoped to a throwaway schema, dropped on exit."""
    schema = f"cloudguard_itest_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(_DATABASE_URL, autocommit=True, connect_timeout=30) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')
        try:
            yield make_conninfo(_DATABASE_URL, options=f"-c search_path={schema},public")
        finally:
            admin.execute(f'DROP SCHEMA "{schema}" CASCADE')


@pytest.fixture(scope="session")
def runtime(
    loop: asyncio.AbstractEventLoop, schema_url: str
) -> Iterator[Any]:
    """The real PostgreSQL runtime (pool, AsyncPostgresSaver, pgvector, audit)."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("DATABASE_URL", schema_url)
        patch.setenv("ANTHROPIC_API_KEY", "")
        patch.setenv("OPENAI_API_KEY", "")
        created = _run(loop, create_runtime())
        assert created.backend == "postgres"
        try:
            yield created
        finally:
            _run(loop, created.aclose())


@pytest.fixture
def mcp(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[tuple[str, dict[str, Any]]], dict[str, Any]]:
    """Replace the MCP subprocess with in-process tools; returns (calls, state)."""
    calls: list[tuple[str, dict[str, Any]]] = []
    state = default_mcp_state()

    @asynccontextmanager
    async def fake_open_mcp_tools() -> AsyncIterator[dict[str, Any]]:
        yield fake_tool_set(calls, state)

    monkeypatch.setattr(agent_module, "_open_mcp_tools", fake_open_mcp_tools)
    return calls, state


async def _fetch_all(runtime: Any, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
    """Run raw SQL on the app pool; rows come back as tuples (pool default is dict).

    Statements that return no rows (UPDATE/DELETE) yield an empty list.
    """
    async with runtime.database.pool.connection() as conn:
        async with conn.cursor(row_factory=tuple_row) as cur:
            await cur.execute(sql, params)
            return await cur.fetchall() if cur.description else []


def _fetch_all_sync(
    loop: asyncio.AbstractEventLoop, runtime: Any, sql: str, params: tuple[Any, ...] = ()
) -> list[Any]:
    return _run(loop, _fetch_all(runtime, sql, params))


async def _record_pending(runtime: Any, thread_id: str) -> bool:
    return await runtime.audit.record_pending(
        thread_id=thread_id,
        alert="integration test alert",
        cost_data={"provider": "AWS"},
        logs_snapshot="[embedding-worker] WARN HTTP 429",
        runbook_id="RB-429-RETRY-LOOP",
        chunk_id="RB-429-RETRY-LOOP::chunk-00",
        runbook_passage="integration test passage",
        root_cause="integration test",
        target_service="embedding-worker",
        proposed_action="restart_worker",
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
    )


def _new_thread_id() -> str:
    return f"itest-{uuid.uuid4().hex[:16]}"


def _markdown(body: str, *, runbook_id: str = "RB-ITEST-UPSERT") -> str:
    return (
        "---\n"
        f"runbook_id: {runbook_id}\n"
        'title: "Integration Test Runbook"\n'
        "service_tag: embedding-worker\n"
        "last_verified_at: 2026-12-20T00:00:00Z\n"
        "max_age_days: 90\n"
        "change_type: minor\n"
        "---\n\n"
        f"{body}\n"
    )


# ---------------------------------------------------------------------------
# Schema, extension, and index
# ---------------------------------------------------------------------------


def test_pgvector_schema_setup(loop, runtime) -> None:
    rows = _fetch_all_sync(
        loop, runtime, "SELECT extversion FROM pg_extension WHERE extname = 'vector'"
    )
    assert rows, "the vector extension must be enabled"
    assert rows[0][0]

    embedding_type = _fetch_all_sync(
        loop,
        runtime,
        """
        SELECT udt_name FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'runbook_chunks' AND column_name = 'embedding'
        """,
    )
    assert embedding_type == [("vector",)]

    index = _fetch_all_sync(
        loop,
        runtime,
        "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() "
        "AND tablename = 'runbook_chunks' AND indexname = 'runbook_chunks_embedding_hnsw_idx'",
    )
    assert index and "hnsw" in index[0][0].lower()
    assert "vector_cosine_ops" in index[0][0].lower()

    trigger = _fetch_all_sync(
        loop,
        runtime,
        """
        SELECT t.tgname FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE t.tgname = 'approval_audit_logs_immutable' AND NOT t.tgisinternal
          AND n.nspname = current_schema() AND c.relname = 'approval_audit_logs'
        """,
    )
    assert trigger == [("approval_audit_logs_immutable",)]

    # The app's tables live in the throwaway schema, not beside real data.
    app_tables = _fetch_all_sync(
        loop,
        runtime,
        """
        SELECT table_name FROM information_schema.tables
        WHERE table_schema = current_schema()
          AND table_name IN ('runbook_chunks', 'approval_audit_logs', 'checkpoints')
        ORDER BY table_name
        """,
    )
    assert [row[0] for row in app_tables] == [
        "approval_audit_logs",
        "checkpoints",
        "runbook_chunks",
    ]


# ---------------------------------------------------------------------------
# Markdown runbook upsert + cosine retrieval
# ---------------------------------------------------------------------------


def test_markdown_runbook_upsert_and_cosine_search(loop, runtime) -> None:
    seeded = _fetch_all_sync(
        loop,
        runtime,
        "SELECT runbook_id, version, vector_dims(embedding) FROM runbook_chunks ORDER BY runbook_id",
    )
    assert seeded, "runbooks/*.md must be seeded on startup"
    assert {row[0] for row in seeded} >= {"RB-429-RETRY-LOOP", "RB-OOM-CRASHLOOP"}
    assert all(row[1] == 1 for row in seeded)
    assert all(row[2] == 384 for row in seeded)

    # Cosine retrieval picks the semantically right Markdown runbook.
    oom = _run(
        loop,
        runtime.runbooks.retrieve(
            "embedding-worker pod was OOMKilled with exit code 137 and is "
            "crashlooping after a memory leak"
        ),
    )
    assert oom.runbook_id == "RB-OOM-CRASHLOOP"
    assert oom.chunk_id and oom.chunk_id.startswith("RB-OOM-CRASHLOOP::")
    assert 0.0 < oom.similarity <= 1.0

    throttle = _run(
        loop,
        runtime.runbooks.retrieve(
            "Bedrock provisioned throughput exhausted; model invocations are "
            "being throttled against the provisioned quota"
        ),
    )
    assert throttle.runbook_id == "RB-BEDROCK-THROTTLE"

    retry_loop = _run(
        loop,
        runtime.runbooks.retrieve(
            "embedding-worker is in a tight HTTP 429 Too Many Requests retry "
            "loop because exponential backoff and jitter are not configured"
        ),
    )
    assert retry_loop.runbook_id == "RB-429-RETRY-LOOP"

    # Upsert lifecycle for a dedicated test runbook: create, unchanged,
    # minor update, breaking update.
    try:
        created = _run(loop, runtime.runbooks.ingest_runbooks(
            [parse_markdown_runbook(_markdown(UPSERT_RUNBOOK_BODY), filename="itest.md")]
        ))
        assert [(r.chunk_id, r.status, r.version) for r in created] == [
            ("RB-ITEST-UPSERT::chunk-00", "created", 1)
        ]

        unchanged = _run(loop, runtime.runbooks.ingest_runbooks(
            [parse_markdown_runbook(_markdown(UPSERT_RUNBOOK_BODY), filename="itest.md")]
        ))
        assert unchanged[0].status == "unchanged"
        assert unchanged[0].version == 1

        minor_body = UPSERT_RUNBOOK_BODY.replace(
            "When the zebra", "When a zebra"
        )
        minor = _run(loop, runtime.runbooks.ingest_runbooks(
            [parse_markdown_runbook(_markdown(minor_body), filename="itest.md")]
        ))
        assert minor[0].status == "minor_update"
        assert minor[0].is_breaking is False
        assert minor[0].version == 2

        breaking_body = minor_body.replace("base=2s", "base=5s")
        breaking = _run(loop, runtime.runbooks.ingest_runbooks(
            [parse_markdown_runbook(_markdown(breaking_body), filename="itest.md")]
        ))
        assert breaking[0].status == "breaking_update"
        assert breaking[0].is_breaking is True
        assert breaking[0].version == 3

        current = _run(loop, runtime.runbooks.get_chunk("RB-ITEST-UPSERT::chunk-00"))
        assert current is not None
        assert current.version == 3
        assert "base=5s" in current.content
        assert current.content_hash == breaking[0].content_hash

        # The re-embedded chunk is retrievable by its distinctive content.
        found = _run(
            loop,
            runtime.runbooks.retrieve("zebra quantum flux capacitor overheating"),
        )
        assert found.runbook_id == "RB-ITEST-UPSERT"
        assert "base=5s" in found.content
    finally:
        _fetch_all_sync(
            loop, runtime, "DELETE FROM runbook_chunks WHERE runbook_id = %s",
            ("RB-ITEST-UPSERT",),
        )


# ---------------------------------------------------------------------------
# AsyncPostgresSaver checkpoint resume
# ---------------------------------------------------------------------------


def test_async_postgres_saver_checkpoint_resume(loop, runtime, mcp) -> None:
    calls, _state = mcp
    thread_id = _new_thread_id()
    config = {"configurable": {"thread_id": thread_id}}

    paused = _run(
        loop,
        runtime.graph.ainvoke(
            {
                "alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310",
                "thread_id": thread_id,
                "expires_at": compute_expires_at(),
            },
            config,
        ),
    )
    snapshot = _run(loop, runtime.graph.aget_state(config))
    assert snapshot.interrupts, "graph must pause at the approval gate"
    assert snapshot.next == ("approval_gate",)
    assert paused["runbook_id"] == "RB-429-RETRY-LOOP"
    assert paused["target_service"] == "embedding-worker"

    # The checkpoint is durable in Postgres, not just in process memory.
    checkpoints = _fetch_all_sync(
        loop, runtime, "SELECT COUNT(*) FROM checkpoints WHERE thread_id = %s", (thread_id,)
    )
    assert checkpoints[0][0] >= 1

    audit = _run(loop, runtime.audit.get_approval(thread_id))
    assert audit is not None and audit["decision"] == "pending"
    assert audit["runbook_id"] == "RB-429-RETRY-LOOP"
    assert audit["claimed_until"] is None

    final = _run(loop, runtime.graph.ainvoke(Command(resume=True), config))
    assert final["approved"] is True
    assert "Successfully restarted embedding-worker" in final["execution_result"]
    assert [c for c in calls if c[0] == "restart_worker"] == [
        ("restart_worker", {"service_name": "embedding-worker"})
    ]
    assert _run(loop, runtime.graph.aget_state(config)).next == ()


# ---------------------------------------------------------------------------
# Atomic claim concurrency + lease reclaim
# ---------------------------------------------------------------------------


def test_atomic_claim_concurrency_and_lease_reclaim(loop, runtime) -> None:
    thread_id = _new_thread_id()
    assert _run(loop, _record_pending(runtime, thread_id)) is True
    lease = get_approval_lease_seconds()

    async def race() -> list[bool]:
        return list(
            await asyncio.gather(*(runtime.audit.claim_approval(thread_id) for _ in range(8))
            )
        )

    outcomes = _run(loop, race())
    assert sorted(outcomes) == [False] * 7 + [True]

    claimed = _run(loop, runtime.audit.get_approval(thread_id))
    assert claimed["decision"] == "processing"
    claimed_until = datetime.fromisoformat(claimed["claimed_until"])
    remaining = (claimed_until - datetime.now(timezone.utc)).total_seconds()
    assert lease - 10 <= remaining <= lease + 1, claimed_until

    # A live lease cannot be claimed again, and the holder can extend it.
    assert _run(loop, runtime.audit.claim_approval(thread_id)) is False
    before = _run(loop, runtime.audit.get_approval(thread_id))["claimed_until"]
    time.sleep(0.05)
    assert _run(loop, runtime.audit.renew_lease(thread_id)) is True
    assert _run(loop, runtime.audit.get_approval(thread_id))["claimed_until"] > before

    # Simulate a worker that died mid-execution: its lease has lapsed.
    _fetch_all_sync(
        loop,
        runtime,
        "UPDATE approval_audit_logs SET claimed_until = now() - interval '1 second' "
        "WHERE thread_id = %s",
        (thread_id,),
    )
    assert _run(loop, runtime.audit.claim_approval(thread_id)) is True

    # Finalize, after which no claim can ever succeed again.
    assert _run(loop, runtime.audit.record_decision(
        thread_id=thread_id,
        decision="approved",
        approver_id="integration-test",
        execution_result="Successfully restarted embedding-worker",
    )) is True
    assert _run(loop, runtime.audit.claim_approval(thread_id)) is False
    assert _run(loop, runtime.audit.renew_lease(thread_id)) is False


# ---------------------------------------------------------------------------
# Audit immutability trigger
# ---------------------------------------------------------------------------


def test_audit_immutability_trigger(loop, runtime) -> None:
    thread_id = _new_thread_id()
    assert _run(loop, _record_pending(runtime, thread_id)) is True

    with pytest.raises(psycopg.Error, match="immutable"):
        _fetch_all_sync(
            loop, runtime, "DELETE FROM approval_audit_logs WHERE thread_id = %s", (thread_id,)
        )

    # While pending, the decision columns are writable but history is not.
    for sql in IMMUTABLE_COLUMN_SQL.values():
        with pytest.raises(psycopg.Error, match="transition"):
            _fetch_all_sync(loop, runtime, sql, (thread_id,))

    assert _run(loop, runtime.audit.claim_approval(thread_id)) is True
    with pytest.raises(psycopg.Error, match="transition"):
        _fetch_all_sync(
            loop,
            runtime,
            "UPDATE approval_audit_logs SET decision = 'pending' WHERE thread_id = %s",
            (thread_id,),
        )
    # While processing, only the lease may change; decision metadata is
    # written once, at finalization.
    for sql in (
        "UPDATE approval_audit_logs SET approver_id = 'early' WHERE thread_id = %s",
        "UPDATE approval_audit_logs SET execution_result = 'prewritten' WHERE thread_id = %s",
        "UPDATE approval_audit_logs SET decided_at = now() WHERE thread_id = %s",
    ):
        with pytest.raises(psycopg.Error, match="transition"):
            _fetch_all_sync(loop, runtime, sql, (thread_id,))
    assert _run(loop, runtime.audit.renew_lease(thread_id)) is True

    # The legal path: processing -> approved sets decided_at automatically.
    assert _run(loop, runtime.audit.record_decision(
        thread_id=thread_id,
        decision="approved",
        approver_id="integration-test",
        execution_result="done",
    )) is True
    finalized = _run(loop, runtime.audit.get_approval(thread_id))
    assert finalized["decision"] == "approved"
    assert finalized["decided_at"] is not None

    # A finalized row is frozen entirely: no edits, no reopen, no delete.
    for sql in (
        "UPDATE approval_audit_logs SET decision = 'rejected' WHERE thread_id = %s",
        "UPDATE approval_audit_logs SET approver_id = 'someone-else' WHERE thread_id = %s",
        "UPDATE approval_audit_logs SET execution_result = 'rewritten' WHERE thread_id = %s",
        *IMMUTABLE_COLUMN_SQL.values(),
    ):
        with pytest.raises(psycopg.Error, match="finalized"):
            _fetch_all_sync(loop, runtime, sql, (thread_id,))
    with pytest.raises(psycopg.Error, match="immutable"):
        _fetch_all_sync(
            loop, runtime, "DELETE FROM approval_audit_logs WHERE thread_id = %s", (thread_id,)
        )

    # Rejected decisions are immutable in the same way.
    rejected_id = _new_thread_id()
    assert _run(loop, _record_pending(runtime, rejected_id)) is True
    assert _run(loop, runtime.audit.record_decision(
        thread_id=rejected_id,
        decision="rejected",
        approver_id="integration-test",
        execution_result="Remediation rejected by operator",
    )) is True
    with pytest.raises(psycopg.Error, match="finalized"):
        _fetch_all_sync(
            loop,
            runtime,
            "UPDATE approval_audit_logs SET decision = 'approved' WHERE thread_id = %s",
            (rejected_id,),
        )


# ---------------------------------------------------------------------------
# Full HTTP approval flow on the Postgres runtime
# ---------------------------------------------------------------------------


def test_approval_flow_over_http_with_postgres(
    loop, runtime, schema_url, mcp, monkeypatch
) -> None:
    calls, _state = mcp
    auth_headers = {"X-API-Key": "itest-cloudguard-key", "X-Approver-Id": "oncall@example.com"}
    monkeypatch.setenv("DATABASE_URL", schema_url)
    monkeypatch.setenv("CLOUDGUARD_API_KEY", "itest-cloudguard-key")
    monkeypatch.setenv("CLOUDGUARD_AGENT_KEYS", "")
    monkeypatch.setenv("CLOUDGUARD_APPROVER_KEYS", "")
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", "")
    monkeypatch.setenv("CLOUDGUARD_JWT_JWKS_URL", "")
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "10000")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "")
    monkeypatch.setenv("SLACK_APPROVAL_CHANNEL", "")
    # psycopg async needs a SelectorEventLoop inside the test portal as well.
    test_client = TestClient(
        main_module.app, backend_options={"loop_factory": asyncio.SelectorEventLoop}
    )

    with test_client as http:
        assert http.app.state.runtime.backend == "postgres"

        paused = http.post(
            "/triage", headers=auth_headers, json={"alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"}
        )
        assert paused.status_code == 200, paused.text
        thread_id = paused.json()["thread_id"]
        assert paused.json()["runbook_id"] == "RB-429-RETRY-LOOP"

        # A second worker claims and then stalls (simulating a crash mid-execution).
        assert _run(loop, http.app.state.runtime.audit.claim_approval(thread_id)) is True
        busy = http.post(
            "/triage/approve", headers=auth_headers, json={"thread_id": thread_id, "approved": True}
        )
        assert busy.status_code == 409

        _fetch_all_sync(
            loop,
            runtime,
            "UPDATE approval_audit_logs SET claimed_until = now() - interval '1 second' "
            "WHERE thread_id = %s",
            (thread_id,),
        )
        recovered = http.post(
            "/triage/approve", headers=auth_headers, json={"thread_id": thread_id, "approved": True}
        )
        assert recovered.status_code == 200, recovered.text
        assert recovered.json()["status"] == "completed"
        assert [c for c in calls if c[0] == "restart_worker"] == [
            ("restart_worker", {"service_name": "embedding-worker"})
        ]

        audit = http.get(f"/audit/{thread_id}", headers=auth_headers).json()[0]
        assert audit["decision"] == "approved"
        assert audit["approver_id"] == "oncall@example.com"
        assert audit["claimed_until"] is not None

        exported = http.get("/triage/eval-export", headers=auth_headers).json()
        assert thread_id in {record["thread_id"] for record in exported}

        # The tamper-evident chain is exposed over HTTP and covers this row.
        report = http.get("/audit/verify-chain", headers=auth_headers)
        assert report.status_code == 200, report.text
        assert report.json()["valid"] is True
        assert report.json()["hashed_rows"] >= 1
        assert report.json()["verified_decisions"] >= 1


# ---------------------------------------------------------------------------
# Tamper-evident hash chain on real PostgreSQL
# ---------------------------------------------------------------------------

RICH_COST_DATA = {
    "provider": "AWS",
    "nested": {"z": [1, 2.5, None, True, "é"], "a": 0.1},
    "big": 12345678901234,
    "ratio": 6.9,
    "unicode": "dépassement ✓",
}


async def _record_rich(runtime: Any, thread_id: str) -> bool:
    """Insert an audit row whose values are awkward to round-trip through JSONB."""
    return await runtime.audit.record_pending(
        thread_id=thread_id,
        alert="Dépassement de coût — spike reported by ops@corp.example ✓",
        cost_data=dict(RICH_COST_DATA),
        logs_snapshot=(
            "[embedding-worker] ERROR HTTP 429 — tight retry loop\n"
            "[embedding-worker] WARN throttle quota exceeded"
        ),
        runbook_id="RB-429-RETRY-LOOP",
        chunk_id="RB-429-RETRY-LOOP::chunk-00",
        runbook_passage="Runbook passage with unicode: ✓ ✓",
        root_cause="root cause ✓",
        target_service="embedding-worker",
        proposed_action="restart_worker",
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
        runbook_version=1,
        runbook_content_hash="ab" * 32,
        last_verified_at="2026-12-20T00:00:00Z",
    )


def _reasons(report: dict[str, Any]) -> set[tuple[str, str]]:
    return {(error["thread_id"], error["reason"]) for error in report["errors"]}


def test_hash_chain_round_trips_postgres_types(loop, runtime) -> None:
    ids = [_new_thread_id() for _ in range(3)]
    for thread_id in ids:
        assert _run(loop, _record_rich(runtime, thread_id)) is True

    mine = [row for row in _run(loop, runtime.audit.chain_rows()) if row["thread_id"] in ids]
    assert [row["id"] for row in mine] == sorted(row["id"] for row in mine)
    assert all(len(row["row_hash"]) == 64 for row in mine)
    assert mine[1]["prev_hash"] == mine[0]["row_hash"]
    assert mine[2]["prev_hash"] == mine[1]["row_hash"]
    assert mine[0]["prev_hash"] != GENESIS_HASH or mine[0]["id"] == min(
        row["id"] for row in _run(loop, runtime.audit.chain_rows()) if row["row_hash"]
    )

    # Every hashed column re-reads to the exact bytes that were hashed: the
    # chain verifies only if JSONB numbers, unicode, nesting, and timestamptz
    # all canonicalize identically before and after storage.
    report = _run(loop, runtime.audit.verify_chain())
    assert report["valid"] is True, report["first_break"]
    assert report["hashed_rows"] >= 3
    assert report["legacy_unhashed_rows"] == 0

    # Finalizing seals the decision with its own hash.
    assert _run(loop, runtime.audit.claim_approval(ids[0])) is True
    assert _run(loop, runtime.audit.record_decision(
        thread_id=ids[0],
        decision="approved",
        approver_id="intégration-test",
        execution_result="Successfully restarted embedding-worker ✓",
    )) is True
    sealed = _run(loop, runtime.audit.get_approval(ids[0]))
    assert len(sealed["decision_hash"]) == 64
    assert sealed["row_hash"] == mine[0]["row_hash"], "finalizing must not move the chain link"
    report = _run(loop, runtime.audit.verify_chain())
    assert report["valid"] is True, report["first_break"]
    assert report["verified_decisions"] >= 1

    # Timestamps hash identically whatever time zone the session reports them in.
    inserted = _run(loop, runtime.audit.get_approval(ids[1]))
    expected_expiry = datetime.fromisoformat(inserted["expires_at"]).isoformat()

    async def read_in_other_zone() -> datetime:
        async with runtime.database.pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL TIME ZONE 'Asia/Kolkata'")
                cur = await conn.execute(
                    "SELECT expires_at FROM approval_audit_logs WHERE thread_id = %s",
                    (ids[1],),
                )
                return (await cur.fetchone())["expires_at"]

    zoned = _run(loop, read_in_other_zone())
    assert zoned.utcoffset() == timedelta(hours=5, minutes=30)
    assert as_utc(zoned).isoformat() == expected_expiry


def test_hash_chain_concurrent_inserts_do_not_fork(loop, runtime) -> None:
    before = _run(loop, runtime.audit.verify_chain())["hashed_rows"]
    ids = [_new_thread_id() for _ in range(8)]

    async def insert_concurrently() -> list[bool]:
        return list(await asyncio.gather(*(_record_pending(runtime, t) for t in ids)))

    assert _run(loop, insert_concurrently()) == [True] * 8

    rows = {row["thread_id"]: row for row in _run(loop, runtime.audit.chain_rows())}
    ordered = sorted((rows[thread_id] for thread_id in ids), key=lambda row: row["id"])
    assert all(
        ordered[index]["prev_hash"] == ordered[index - 1]["row_hash"]
        for index in range(1, len(ordered))
    ), "concurrent inserts must chain in id order, not fork"
    assert len({row["prev_hash"] for row in ordered}) == len(ordered)

    report = _run(loop, runtime.audit.verify_chain())
    assert report["valid"] is True, report["first_break"]
    assert report["hashed_rows"] == before + 8


def test_hash_columns_are_protected_by_the_trigger(loop, runtime) -> None:
    thread_id = _new_thread_id()
    assert _run(loop, _record_pending(runtime, thread_id)) is True

    # The chain is written once: neither link nor row hash may change, and a
    # decision hash may not be written before the decision is final.
    for sql in (
        "UPDATE approval_audit_logs SET row_hash = repeat('a', 64) WHERE thread_id = %s",
        "UPDATE approval_audit_logs SET prev_hash = repeat('b', 64) WHERE thread_id = %s",
        "UPDATE approval_audit_logs SET decision_hash = repeat('c', 64) WHERE thread_id = %s",
    ):
        with pytest.raises(psycopg.Error, match="transition"):
            _fetch_all_sync(loop, runtime, sql, (thread_id,))

    assert _run(loop, runtime.audit.claim_approval(thread_id)) is True
    with pytest.raises(psycopg.Error, match="transition"):
        _fetch_all_sync(
            loop,
            runtime,
            "UPDATE approval_audit_logs SET decision_hash = repeat('d', 64) WHERE thread_id = %s",
            (thread_id,),
        )

    assert _run(loop, runtime.audit.record_decision(
        thread_id=thread_id,
        decision="rejected",
        approver_id="integration-test",
        execution_result="Remediation rejected by operator",
    )) is True
    with pytest.raises(psycopg.Error, match="finalized"):
        _fetch_all_sync(
            loop,
            runtime,
            "UPDATE approval_audit_logs SET decision_hash = NULL WHERE thread_id = %s",
            (thread_id,),
        )
    assert _run(loop, runtime.audit.verify_chain())["valid"] is True


def test_hash_chain_detects_tampering_with_the_trigger_disabled(loop, runtime) -> None:
    """The threat model: an attacker with DB privileges disables the trigger."""
    tampered = _new_thread_id()
    first, removed, after = (_new_thread_id() for _ in range(3))
    for thread_id in (tampered, first, removed, after):
        assert _run(loop, _record_pending(runtime, thread_id)) is True
    assert _run(loop, runtime.audit.claim_approval(tampered)) is True
    assert _run(loop, runtime.audit.record_decision(
        thread_id=tampered,
        decision="approved",
        approver_id="real-approver",
        execution_result="done",
    )) is True
    assert _run(loop, runtime.audit.verify_chain())["valid"] is True
    rows = {row["thread_id"]: row for row in _run(loop, runtime.audit.chain_rows())}

    _fetch_all_sync(
        loop,
        runtime,
        "ALTER TABLE approval_audit_logs DISABLE TRIGGER approval_audit_logs_immutable",
    )
    try:
        # 1. The approver is swapped: only the decision hash notices.
        _fetch_all_sync(
            loop, runtime,
            "UPDATE approval_audit_logs SET approver_id = 'mallory' WHERE thread_id = %s",
            (tampered,),
        )
        report = _run(loop, runtime.audit.verify_chain())
        assert report["valid"] is False
        assert (tampered, "decision_hash_mismatch") in _reasons(report)

        # 2. The request itself is rewritten.
        _fetch_all_sync(
            loop, runtime,
            "UPDATE approval_audit_logs SET alert = 'nothing happened' WHERE thread_id = %s",
            (tampered,),
        )
        report = _run(loop, runtime.audit.verify_chain())
        assert (tampered, "row_hash_mismatch") in _reasons(report)

        # 3. A middle row is deleted: the next row points at a hash nobody holds.
        #    (The `tampered` row is still altered at this point, so the deleted
        #    row's successor is not necessarily the first break reported.)
        _fetch_all_sync(
            loop, runtime,
            "DELETE FROM approval_audit_logs WHERE thread_id = %s",
            (removed,),
        )
        report = _run(loop, runtime.audit.verify_chain())
        assert report["valid"] is False
        link_error = next(error for error in report["errors"] if error["thread_id"] == after)
        assert link_error == {
            "id": rows[after]["id"],
            "thread_id": after,
            "reason": "chain_link_mismatch",
            "expected_prev_hash": rows[first]["row_hash"],
        }

        # Restore the original bytes: an untampered chain verifies again.
        _fetch_all_sync(
            loop, runtime,
            "UPDATE approval_audit_logs SET alert = %s, approver_id = %s WHERE thread_id = %s",
            (rows[tampered]["alert"], rows[tampered]["approver_id"], tampered),
        )
        ghost = rows[removed]
        columns = ", ".join(ghost)
        placeholders = ", ".join(
            "%s::jsonb" if column == "cost_data" else "%s" for column in ghost
        )
        values = tuple(
            json.dumps(value) if isinstance(value, dict | list) else value
            for value in ghost.values()
        )
        _fetch_all_sync(
            loop, runtime,
            f"INSERT INTO approval_audit_logs ({columns}) VALUES ({placeholders})",
            values,
        )
    finally:
        _fetch_all_sync(
            loop,
            runtime,
            "ALTER TABLE approval_audit_logs ENABLE TRIGGER approval_audit_logs_immutable",
        )

    report = _run(loop, runtime.audit.verify_chain())
    assert report["valid"] is True, report["first_break"]


# ---------------------------------------------------------------------------
# Dashboard list query
# ---------------------------------------------------------------------------


def test_list_approvals_filters_orders_and_serializes_postgres_rows(loop, runtime) -> None:
    """The dashboard's list query returns JSON-ready rows, newest first."""
    first, second, third = _new_thread_id(), _new_thread_id(), _new_thread_id()
    for thread_id in (first, second, third):
        assert _run(loop, _record_pending(runtime, thread_id)) is True
    assert _run(loop, runtime.audit.claim_approval(second)) is True
    assert _run(loop, runtime.audit.record_decision(
        thread_id=second,
        decision="rejected",
        approver_id="integration-test",
        execution_result="Rejected by operator",
    )) is True

    mine = [
        row for row in _run(loop, runtime.audit.list_approvals())
        if row["thread_id"] in {first, second, third}
    ]
    assert [row["thread_id"] for row in mine] == [third, second, first]

    pending_ids = [row["thread_id"] for row in _run(loop, runtime.audit.list_approvals("pending", 50))]
    assert first in pending_ids and third in pending_ids and second not in pending_ids
    rejected = {
        row["thread_id"]: row
        for row in _run(loop, runtime.audit.list_approvals("rejected", 50))
    }
    assert rejected[second]["approver_id"] == "integration-test"
    assert len(_run(loop, runtime.audit.list_approvals(None, 1))) == 1

    # Timestamps come back as ISO strings, in the shape the audit API model expects.
    for row in mine:
        assert isinstance(row["created_at"], str) and isinstance(row["expires_at"], str)
        datetime.fromisoformat(row["created_at"])
        assert row["cost_data"] == {"provider": "AWS"}
    assert isinstance(mine[1]["decided_at"], str) and mine[1]["decision_hash"]

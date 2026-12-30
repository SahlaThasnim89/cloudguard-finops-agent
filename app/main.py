"""CloudGuard AI — FastAPI HTTP backend for autonomous incident triage."""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import Body, FastAPI, HTTPException, Request
from langgraph.types import Command
from pydantic import BaseModel, Field

from app.agent import compute_expires_at
from app.runtime import Runtime, create_runtime

logger = logging.getLogger(__name__)

DEFAULT_ALERT = "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create the Postgres or in-memory runtime on startup, close it on shutdown."""
    runtime = await create_runtime()
    app.state.runtime = runtime
    try:
        yield
    finally:
        await runtime.aclose()


app = FastAPI(
    title="CloudGuard AI",
    description="Autonomous FinOps & Cloud Incident Triage Agent API",
    version="0.3.0",
    lifespan=lifespan,
)


class TriageRequest(BaseModel):
    """Payload to start a new incident triage workflow."""

    alert: str = Field(
        default=DEFAULT_ALERT,
        description="Alert description triggering the triage workflow.",
    )


class TriageResponse(BaseModel):
    """Response returned when the triage workflow pauses for operator approval."""

    thread_id: str
    status: Literal["awaiting_approval"]
    target_service: str
    root_cause: str
    proposed_action: str
    runbook_guidance: str
    runbook_id: str | None
    chunk_id: str | None
    runbook_passage: str
    expires_at: str
    cost_data: dict[str, Any]


class ApprovalRequest(BaseModel):
    """Operator decision payload to approve or reject a paused triage thread."""

    thread_id: str = Field(..., min_length=1)
    approved: bool
    approver_id: str = Field(
        default="operator",
        min_length=1,
        max_length=200,
        description="Identifier of the human operator making the decision.",
    )


class ApprovalResponse(BaseModel):
    """Response returned after resuming the triage workflow."""

    thread_id: str
    status: Literal["completed", "rejected"]
    approved: bool
    execution_result: str


class AuditEntry(BaseModel):
    """One immutable approval audit record."""

    id: int
    thread_id: str
    alert: str
    cost_data: dict[str, Any] | None = None
    logs_snapshot: str | None = None
    runbook_id: str | None = None
    chunk_id: str | None = None
    runbook_passage: str | None = None
    root_cause: str | None = None
    target_service: str | None = None
    proposed_action: str | None = None
    decision: str
    approver_id: str | None = None
    expires_at: str
    execution_result: str | None = None
    created_at: str
    decided_at: str | None = None


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["ok"]


def _runtime(request: Request) -> Runtime:
    """Return the runtime initialized by the FastAPI lifespan."""
    return request.app.state.runtime


def _parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _is_expired(expires_at: str | None) -> bool:
    """Return True when the approval window has elapsed."""
    if not expires_at:
        return False
    return datetime.now(timezone.utc) > _parse_timestamp(expires_at)


async def _finalize_audit(
    runtime: Runtime,
    *,
    thread_id: str,
    decision: str,
    approver_id: str,
    execution_result: str | None,
) -> None:
    """Record the final audit decision without masking an already-executed action."""
    try:
        updated = await runtime.audit.record_decision(
            thread_id=thread_id,
            decision=decision,
            approver_id=approver_id,
            execution_result=execution_result,
        )
        if not updated:
            logger.warning(
                "No pending approval_audit_logs row updated for thread %s (decision=%s).",
                thread_id,
                decision,
            )
    except Exception:
        logger.exception("Failed to finalize audit record for thread %s", thread_id)


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Return service liveness status."""
    return HealthResponse(status="ok")


@app.post("/triage", response_model=TriageResponse)
async def start_triage(
    request: Request,
    payload: TriageRequest = Body(default_factory=TriageRequest),
) -> TriageResponse:
    """Trigger a triage run and pause at the HITL approval gate."""
    runtime = _runtime(request)
    alert_text = payload.alert.strip() or DEFAULT_ALERT
    thread_id = str(uuid.uuid4())
    expires_at = compute_expires_at()
    config = {"configurable": {"thread_id": thread_id}}

    result = await runtime.graph.ainvoke(
        {
            "alert": alert_text,
            "thread_id": thread_id,
            "expires_at": expires_at,
        },
        config=config,
    )
    snapshot = await runtime.graph.aget_state(config)
    if not snapshot.interrupts:
        raise HTTPException(
            status_code=500,
            detail="Triage workflow did not reach the approval gate as expected.",
        )

    passage = result.get("runbook_passage", "")
    return TriageResponse(
        thread_id=thread_id,
        status="awaiting_approval",
        target_service=result.get("target_service", ""),
        root_cause=result.get("root_cause", ""),
        proposed_action=result.get("proposed_action", ""),
        runbook_guidance=passage,
        runbook_id=result.get("runbook_id"),
        chunk_id=result.get("chunk_id"),
        runbook_passage=passage,
        expires_at=result.get("expires_at") or expires_at,
        cost_data=result.get("cost_data", {}),
    )


@app.post("/triage/approve", response_model=ApprovalResponse)
async def approve_triage(
    request: Request,
    payload: ApprovalRequest,
) -> ApprovalResponse:
    """Resume an interrupted thread; reject expired approvals with HTTP 410."""
    runtime = _runtime(request)
    config = {"configurable": {"thread_id": payload.thread_id}}
    snapshot = await runtime.graph.aget_state(config)

    if not snapshot.created_at or not snapshot.interrupts:
        raise HTTPException(
            status_code=404,
            detail=f"Thread '{payload.thread_id}' was not found or is not awaiting approval.",
        )

    expires_at = (snapshot.values or {}).get("expires_at")
    if _is_expired(expires_at):
        await _finalize_audit(
            runtime,
            thread_id=payload.thread_id,
            decision="expired",
            approver_id=payload.approver_id,
            execution_result="Approval window expired before operator decision",
        )
        raise HTTPException(
            status_code=410,
            detail=f"Approval window for thread '{payload.thread_id}' expired at {expires_at}.",
        )

    result = await runtime.graph.ainvoke(Command(resume=payload.approved), config=config)
    approved = bool(result.get("approved", False))
    status: Literal["completed", "rejected"] = "completed" if approved else "rejected"
    decision = "approved" if approved else "rejected"
    execution_result = result.get("execution_result", "")

    await _finalize_audit(
        runtime,
        thread_id=payload.thread_id,
        decision=decision,
        approver_id=payload.approver_id,
        execution_result=execution_result,
    )

    return ApprovalResponse(
        thread_id=payload.thread_id,
        status=status,
        approved=approved,
        execution_result=execution_result,
    )


@app.get("/audit/{thread_id}", response_model=list[AuditEntry])
async def get_audit_trail(thread_id: str, request: Request) -> list[AuditEntry]:
    """Return the immutable approval audit record for a triage thread."""
    runtime = _runtime(request)
    row = await runtime.audit.get_approval(thread_id)
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=f"No audit entries found for thread '{thread_id}'.",
        )
    return [AuditEntry(**row)]


def selector_loop_factory(use_subprocess: bool = False) -> asyncio.AbstractEventLoop:
    """Return a SelectorEventLoop (psycopg async is incompatible with Proactor)."""
    return asyncio.SelectorEventLoop()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.getenv("API_HOST", "0.0.0.0"),
        port=int(os.getenv("API_PORT", "8001")),
        reload=True,
        loop="app.main:selector_loop_factory" if sys.platform == "win32" else "auto",
    )

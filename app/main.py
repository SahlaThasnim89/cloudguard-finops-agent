"""CloudGuard AI — FastAPI HTTP backend for autonomous incident triage."""

from __future__ import annotations

import os
import uuid
from typing import Any, Literal

from fastapi import Body, FastAPI, HTTPException
from langgraph.types import Command
from pydantic import BaseModel, Field

from app.agent import graph

DEFAULT_ALERT = "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"

app = FastAPI(
    title="CloudGuard AI",
    description="Autonomous FinOps & Cloud Incident Triage Agent API",
    version="0.1.0",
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
    cost_data: dict[str, Any]


class ApprovalRequest(BaseModel):
    """Operator decision payload to approve or reject a paused triage thread."""

    thread_id: str = Field(..., min_length=1)
    approved: bool


class ApprovalResponse(BaseModel):
    """Response returned after resuming the triage workflow."""

    thread_id: str
    status: Literal["completed", "rejected"]
    approved: bool
    execution_result: str


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["ok"]


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Return service liveness status."""
    return HealthResponse(status="ok")


@app.post("/triage", response_model=TriageResponse)
async def start_triage(
    payload: TriageRequest = Body(default_factory=TriageRequest),
) -> TriageResponse:
    """Trigger a triage run and pause at the HITL approval gate."""
    alert_text = payload.alert.strip() or DEFAULT_ALERT
    thread_id = str(uuid.uuid4())
    config = {"configurable": {"thread_id": thread_id}}

    result = await graph.ainvoke({"alert": alert_text}, config=config)
    snapshot = await graph.aget_state(config)
    if not snapshot.interrupts:
        raise HTTPException(
            status_code=500,
            detail="Triage workflow did not reach the approval gate as expected.",
        )

    return TriageResponse(
        thread_id=thread_id,
        status="awaiting_approval",
        target_service=result.get("target_service", ""),
        root_cause=result.get("root_cause", ""),
        proposed_action=result.get("proposed_action", ""),
        runbook_guidance=result.get("runbook_guidance", ""),
        cost_data=result.get("cost_data", {}),
    )


@app.post("/triage/approve", response_model=ApprovalResponse)
async def approve_triage(payload: ApprovalRequest) -> ApprovalResponse:
    """Resume an interrupted triage thread with the operator's approval decision."""
    config = {"configurable": {"thread_id": payload.thread_id}}
    snapshot = await graph.aget_state(config)

    if not snapshot.created_at or not snapshot.interrupts:
        raise HTTPException(
            status_code=404,
            detail=f"Thread '{payload.thread_id}' was not found or is not awaiting approval.",
        )

    result = await graph.ainvoke(Command(resume=payload.approved), config=config)
    approved = bool(result.get("approved", False))
    status: Literal["completed", "rejected"] = "completed" if approved else "rejected"

    return ApprovalResponse(
        thread_id=payload.thread_id,
        status=status,
        approved=approved,
        execution_result=result.get("execution_result", ""),
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.getenv("API_HOST", "0.0.0.0"),
        port=int(os.getenv("API_PORT", "8001")),
        reload=True,
    )

"""CloudGuard AI — FastAPI HTTP backend for autonomous incident triage."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from langgraph.types import Command
from pydantic import BaseModel, Field

from app import slack as slack_module
from app.agent import compute_expires_at
from app.auth import (
    Principal,
    authenticate,
    auth_config_summary,
    require_agent_role,
    require_approver_role,
    require_reader_role,
    resolve_approver_id,
)
from app.config import (
    PROJECT_ROOT,
    get_approval_lease_seconds,
    is_service_allowed,
)
from app.ingest import load_runbook_markdown_files, parse_markdown_runbook
from app.oidc import router as oidc_router
from app.runtime import Runtime, create_runtime

logger = logging.getLogger(__name__)

DEFAULT_ALERT = "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"

# The dashboard is a static shell; everything it shows comes from an
# authenticated endpoint. Only its script and stylesheet are served by the
# static mount; the page itself is a route, so it always carries the headers below.
STATIC_DIR = Path(__file__).resolve().parent / "static"
DASHBOARD_HTML = Path(__file__).resolve().parent / "templates" / "dashboard.html"
HOME_HTML = Path(__file__).resolve().parent / "templates" / "home.html"
SCORECARD_JSON = PROJECT_ROOT / "evals" / "scorecard.json"

# The page holds API keys, so it may only load its own script and stylesheet,
# talk to this origin, and never be framed.
DASHBOARD_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# The landing page shows the product screenshot, so it additionally allows
# images from this origin; otherwise the same policy as the dashboard.
HOME_HEADERS = {
    **DASHBOARD_HEADERS,
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
}


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create the Postgres or in-memory runtime on startup, close it on shutdown."""
    runtime = await create_runtime()
    app.state.runtime = runtime
    auth = auth_config_summary()
    logger.info("Auth configuration: %s", auth)
    if auth["legacy_shared_key"]:
        logger.warning(
            "The legacy shared CLOUDGUARD_API_KEY is active with BOTH agent and "
            "approver roles. Use CLOUDGUARD_AGENT_KEYS / CLOUDGUARD_APPROVER_KEYS "
            "in production so agents can never self-approve."
        )
    try:
        yield
    finally:
        await runtime.aclose()


app = FastAPI(
    title="CloudGuard AI",
    description="Autonomous FinOps & Cloud Incident Triage Agent API",
    version="0.4.0",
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
    runbook_is_stale: bool
    runbook_version: int | None
    runbook_content_hash: str | None
    last_verified_at: str | None
    staleness_warning: str | None
    expires_at: str
    cost_data: dict[str, Any]


class ApprovalRequest(BaseModel):
    """Operator decision payload to approve or reject a paused triage thread.

    The approver identity is never taken from this body: it comes from the
    verified approver credential (scoped key or JWT), or from the
    X-Approver-Id header when using the legacy shared dev key.
    """

    thread_id: str = Field(..., min_length=1)
    approved: bool


class GateEvaluateRequest(BaseModel):
    """Proposed high-risk tool call submitted by an external AI agent."""

    agent_id: str = Field(..., min_length=1, max_length=200)
    target_service: str = Field(..., min_length=1, max_length=200)
    proposed_action: str = Field(
        default="restart_worker", min_length=1, max_length=500
    )
    context: str = Field(default="", max_length=5000)


class GateEvaluateResponse(BaseModel):
    """Response returned when an external agent proposal pauses for approval."""

    thread_id: str
    status: Literal["awaiting_approval"]
    agent_id: str
    target_service: str
    proposed_action: str
    root_cause: str
    runbook_id: str | None
    chunk_id: str | None
    runbook_passage: str
    runbook_guidance: str
    runbook_is_stale: bool
    runbook_version: int | None
    runbook_content_hash: str | None
    last_verified_at: str | None
    staleness_warning: str | None
    expires_at: str
    cost_data: dict[str, Any]


class ApprovalResponse(BaseModel):
    """Response returned after resuming the triage workflow."""

    thread_id: str
    status: Literal["completed", "rejected", "aborted_drift"]
    approved: bool
    execution_result: str
    drift_reason: str | None = None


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
    runbook_is_stale: bool | None = False
    runbook_version: int | None = None
    runbook_content_hash: str | None = None
    last_verified_at: str | None = None
    staleness_warning: str | None = None
    root_cause: str | None = None
    target_service: str | None = None
    proposed_action: str | None = None
    decision: str
    approver_id: str | None = None
    expires_at: str
    claimed_until: str | None = None
    execution_result: str | None = None
    drift_reason: str | None = None
    created_at: str
    decided_at: str | None = None
    prev_hash: str | None = None
    row_hash: str | None = None
    decision_hash: str | None = None


class ChainBreak(BaseModel):
    """The first divergence found while verifying the audit hash chain."""

    id: int | None = None
    thread_id: str | None = None
    reason: str
    expected_prev_hash: str | None = None


class ChainVerification(BaseModel):
    """Result of verifying the tamper-evident audit hash chain."""

    valid: bool
    rows: int
    hashed_rows: int
    legacy_unhashed_rows: int
    verified_decisions: int
    first_break: ChainBreak | None = None
    errors: list[ChainBreak] = []


class WhoamiResponse(BaseModel):
    """Identity and roles carried by the caller's credential."""

    key_id: str
    roles: list[str]
    kind: Literal["api_key", "jwt", "dev_key", "session"]


class EvalExportRecord(BaseModel):
    """One golden evaluation example exported from a completed triage decision."""

    thread_id: str
    alert: str
    cost_data: dict[str, Any] | None = None
    logs_snapshot: str | None = None
    runbook_id: str | None = None
    chunk_id: str | None = None
    runbook_passage: str | None = None
    proposed_action: str | None = None
    decision: Literal["approved", "rejected"]
    approver_id: str | None = None
    decided_at: str | None = None


class RunbookIngestDocument(BaseModel):
    """One Markdown runbook document supplied to the ingest endpoint."""

    content: str | None = None
    markdown: str | None = None
    filename: str | None = None


class RunbookIngestRequest(BaseModel):
    """Request payload for POST /runbooks/ingest."""

    documents: list[RunbookIngestDocument] | None = None
    markdown: str | None = None
    content: str | None = None
    filename: str | None = None


class RunbookIngestResult(BaseModel):
    """Outcome for one ingested chunk."""

    runbook_id: str
    chunk_id: str
    status: str
    is_breaking: bool
    change_type: str
    version: int
    content_hash: str
    detail: str


class RunbookIngestResponse(BaseModel):
    """Response returned by POST /runbooks/ingest."""

    documents_processed: int
    chunks_processed: int
    results: list[RunbookIngestResult]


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
    drift_reason: str | None = None,
) -> None:
    """Record the final audit decision without masking an already-executed action."""
    try:
        updated = await runtime.audit.record_decision(
            thread_id=thread_id,
            decision=decision,
            approver_id=approver_id,
            execution_result=execution_result,
            drift_reason=drift_reason,
        )
        if not updated:
            logger.warning(
                "No pending approval_audit_logs row updated for thread %s (decision=%s).",
                thread_id,
                decision,
            )
    except Exception:
        logger.exception("Failed to finalize audit record for thread %s", thread_id)


_FINAL_DECISIONS = frozenset({"approved", "rejected", "expired"})


async def _run_claimed_graph(
    runtime: Runtime,
    thread_id: str,
    graph_input: Any,
    config: dict[str, Any],
) -> dict[str, Any]:
    """Run a claimed thread to completion while keeping its execution lease alive.

    The lease is renewed every third of the lease window, so a slow but healthy
    worker is never reclaimed. A worker that crashes or is cancelled simply
    stops renewing, and the row becomes reclaimable once the lease expires.
    """
    pending = asyncio.ensure_future(runtime.graph.ainvoke(graph_input, config=config))
    heartbeat = max(0.05, get_approval_lease_seconds() / 3)
    try:
        while True:
            done, _ = await asyncio.wait({pending}, timeout=heartbeat)
            if done:
                return pending.result()
            await runtime.audit.renew_lease(thread_id)
    finally:
        if not pending.done():
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)


async def _process_approval_decision(
    runtime: Runtime,
    *,
    thread_id: str,
    approved: bool,
    approver_id: str,
) -> tuple[int, dict[str, Any]]:
    """Shared atomic approval flow for REST and Slack callers.

    Returns (http_status_code, body_dict). Both callers get identical atomic
    claim, TTL expiry (410), pre-execution drift guard (409), and crash-safe
    lease-recovery behavior.
    """
    config = {"configurable": {"thread_id": thread_id}}
    existing = await runtime.audit.get_approval(thread_id)
    if existing is not None and existing.get("decision") in _FINAL_DECISIONS:
        return 409, {"detail": "Approval already claimed or processed"}

    snapshot = await runtime.graph.aget_state(config)
    if not snapshot.created_at:
        return 404, {
            "detail": f"Thread '{thread_id}' was not found or is not awaiting approval."
        }

    expires_at = (snapshot.values or {}).get("expires_at")
    if _is_expired(expires_at):
        claimed = await runtime.audit.claim_approval(thread_id)
        if not claimed:
            return 409, {"detail": "Approval already claimed or processed"}
        await _finalize_audit(
            runtime,
            thread_id=thread_id,
            decision="expired",
            approver_id=approver_id,
            execution_result="Approval window expired before operator decision",
        )
        return 410, {
            "detail": f"Approval window for thread '{thread_id}' expired at {expires_at}."
        }

    # A live 'processing' lease (another worker is still executing) is rejected
    # here; an expired one from a crashed worker is reclaimed transparently.
    claimed = await runtime.audit.claim_approval(thread_id)
    if not claimed:
        return 409, {"detail": "Approval already claimed or processed"}

    if snapshot.interrupts:
        # Normal path: the approval gate is waiting for this decision.
        result = await _run_claimed_graph(
            runtime, thread_id, Command(resume=approved), config
        )
    elif snapshot.next:
        # A previous claimant crashed after the gate accepted a decision but
        # before execution finished. Continue that earlier decision; the
        # current caller's ``approved`` flag no longer matters.
        logger.warning(
            "Thread %s: expired execution lease reclaimed; resuming mid-execution state.",
            thread_id,
        )
        resumed = await _run_claimed_graph(runtime, thread_id, None, config)
        result = {**(snapshot.values or {}), **resumed}
    else:
        # The tool call completed but the worker died before finalizing the
        # audit row; record what already happened instead of executing twice.
        logger.warning(
            "Thread %s: expired execution lease reclaimed; finalizing an "
            "already-executed decision.",
            thread_id,
        )
        result = dict(snapshot.values or {})
    approved_result = bool(result.get("approved", False))
    execution_aborted = bool(result.get("execution_aborted", False))
    drift_reason = result.get("drift_reason")

    if execution_aborted:
        status: Literal["completed", "rejected", "aborted_drift"] = "aborted_drift"
    else:
        status = "completed" if approved_result else "rejected"
    decision = "approved" if approved_result else "rejected"
    execution_result = result.get("execution_result", "")

    await _finalize_audit(
        runtime,
        thread_id=thread_id,
        decision=decision,
        approver_id=approver_id,
        execution_result=execution_result,
        drift_reason=drift_reason,
    )

    response = ApprovalResponse(
        thread_id=thread_id,
        status=status,
        approved=approved_result,
        execution_result=execution_result,
        drift_reason=drift_reason,
    )
    if execution_aborted:
        return 409, response.model_dump()
    return 200, response.model_dump()


def _slack_outcome(status_code: int, body: dict[str, Any]) -> tuple[str, str]:
    """Map an approval result to a Slack outcome key and display label."""
    status = body.get("status")
    if status_code == 200:
        if status == "completed":
            return "approved", "Approved & Executed"
        if status == "rejected":
            return "rejected", "Rejected"
    if status_code == 410:
        return "expired", "Expired"
    if status_code == 409 and status == "aborted_drift":
        return "aborted_drift", "Aborted due to Runbook/State Drift"
    if status_code == 409:
        return "already_processed", "Already Claimed or Processed"
    if status_code == 404:
        return "not_found", "Thread Not Found"
    return "error", "Error"


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Return service liveness status."""
    return HealthResponse(status="ok")


@app.get("/", include_in_schema=False)
async def home() -> FileResponse:
    """Serve the public product landing page; its dashboard button leads to sign-in."""
    return FileResponse(HOME_HTML, media_type="text/html", headers=HOME_HEADERS)


@app.get("/login", include_in_schema=False)
async def login_alias() -> RedirectResponse:
    """Sign-in alias: the dashboard shows its sign-in screen when there is no session."""
    return RedirectResponse("/dashboard")


@app.post(
    "/triage",
    response_model=TriageResponse,
    dependencies=[Depends(require_agent_role)],
)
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
        runbook_is_stale=bool(result.get("runbook_is_stale", False)),
        runbook_version=result.get("runbook_version"),
        runbook_content_hash=result.get("runbook_content_hash"),
        last_verified_at=result.get("last_verified_at"),
        staleness_warning=result.get("staleness_warning"),
        expires_at=result.get("expires_at") or expires_at,
        cost_data=result.get("cost_data", {}),
    )


@app.post(
    "/gate/evaluate",
    response_model=GateEvaluateResponse,
    dependencies=[Depends(require_agent_role)],
)
async def gate_evaluate(
    request: Request,
    payload: GateEvaluateRequest,
) -> GateEvaluateResponse:
    """Govern a proposed high-risk tool call from any external AI agent."""
    if not is_service_allowed(payload.target_service):
        raise HTTPException(
            status_code=403,
            detail=(
                f"Target service '{payload.target_service}' is not in "
                "ALLOWED_SERVICES"
            ),
        )

    runtime = _runtime(request)
    thread_id = str(uuid.uuid4())
    expires_at = compute_expires_at()
    config = {"configurable": {"thread_id": thread_id}}

    result = await runtime.graph.ainvoke(
        {
            "mode": "gate",
            "alert": payload.context or payload.proposed_action,
            "thread_id": thread_id,
            "expires_at": expires_at,
            "agent_id": payload.agent_id,
            "context": payload.context,
            "target_service": payload.target_service,
            "proposed_action": payload.proposed_action,
        },
        config=config,
    )
    snapshot = await runtime.graph.aget_state(config)
    if not snapshot.interrupts:
        raise HTTPException(
            status_code=500,
            detail="Gate evaluation did not reach the approval gate as expected.",
        )

    passage = result.get("runbook_passage", "")
    return GateEvaluateResponse(
        thread_id=thread_id,
        status="awaiting_approval",
        agent_id=payload.agent_id,
        target_service=result.get("target_service", payload.target_service),
        proposed_action=result.get("proposed_action", payload.proposed_action),
        root_cause=result.get("root_cause", ""),
        runbook_id=result.get("runbook_id"),
        chunk_id=result.get("chunk_id"),
        runbook_passage=passage,
        runbook_guidance=passage,
        runbook_is_stale=bool(result.get("runbook_is_stale", False)),
        runbook_version=result.get("runbook_version"),
        runbook_content_hash=result.get("runbook_content_hash"),
        last_verified_at=result.get("last_verified_at"),
        staleness_warning=result.get("staleness_warning"),
        expires_at=result.get("expires_at") or expires_at,
        cost_data=result.get("cost_data", {}),
    )


@app.post(
    "/triage/approve",
    response_model=ApprovalResponse,
    responses={
        403: {
            "description": "Credential lacks the approver role (agents can never approve)"
        },
        409: {
            "model": ApprovalResponse,
            "description": "Action aborted due to runbook drift or recovered service",
        }
    },
)
async def approve_triage(
    request: Request,
    payload: ApprovalRequest,
    approver_id: str = Depends(resolve_approver_id),
) -> Any:
    """Resume an interrupted thread; reject expired approvals (410) or drift (409)."""
    runtime = _runtime(request)
    status_code, body = await _process_approval_decision(
        runtime,
        thread_id=payload.thread_id,
        approved=payload.approved,
        approver_id=approver_id,
    )
    if status_code == 200:
        return ApprovalResponse(**body)
    if status_code == 409 and body.get("status") == "aborted_drift":
        return JSONResponse(status_code=409, content=body)
    raise HTTPException(
        status_code=status_code,
        detail=body.get("detail", "Approval failed"),
    )


@app.post("/slack/interactions")
async def slack_interactions(request: Request) -> JSONResponse:
    """Handle cryptographically verified Slack interactive approval buttons."""
    raw_body = await request.body()
    timestamp = request.headers.get("X-Slack-Request-Timestamp")
    signature = request.headers.get("X-Slack-Signature")
    if not slack_module.verify_slack_signature(raw_body, timestamp, signature):
        raise HTTPException(
            status_code=401, detail="Invalid or expired Slack signature"
        )

    try:
        payload = slack_module.parse_slack_interaction_payload(
            raw_body, request.headers.get("content-type")
        )
        thread_id, approved, response_url, approver_id = (
            slack_module.extract_slack_decision(payload)
        )
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    runtime = _runtime(request)
    status_code, outcome_body = await _process_approval_decision(
        runtime,
        thread_id=thread_id,
        approved=approved,
        approver_id=approver_id,
    )
    outcome_key, outcome_text = _slack_outcome(status_code, outcome_body)
    detail = (
        outcome_body.get("drift_reason")
        or outcome_body.get("execution_result")
        or outcome_body.get("detail")
    )
    await slack_module.update_slack_response(
        response_url,
        outcome_text,
        detail=detail,
        thread_id=thread_id,
        approver_id=approver_id,
    )
    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "outcome": outcome_key,
            "outcome_text": outcome_text,
            "http_status": status_code,
            "thread_id": thread_id,
            "approver_id": approver_id,
            "detail": detail,
        },
    )


@app.post(
    "/runbooks/ingest",
    response_model=RunbookIngestResponse,
    dependencies=[Depends(require_approver_role)],
)
async def ingest_runbooks(request: Request) -> RunbookIngestResponse:
    """Ingest Markdown runbooks from the request or the runbooks/ directory.

    Runbooks are the governance baseline an agent is checked against, so only
    approver-role credentials may change them.
    """
    runtime = _runtime(request)
    raw_docs: list[tuple[str | None, str]] = []

    content_type = request.headers.get("content-type", "").lower()
    raw_body = await request.body()
    if raw_body.strip():
        if "application/json" in content_type or raw_body.lstrip().startswith(b"{"):
            try:
                data = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=400, detail=f"Invalid JSON payload: {exc}"
                ) from exc
            try:
                payload = RunbookIngestRequest.model_validate(data)
            except Exception as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            if payload.documents:
                for document in payload.documents:
                    text = document.content or document.markdown
                    if not text or not text.strip():
                        raise HTTPException(
                            status_code=400,
                            detail="Each document requires 'content' or 'markdown'.",
                        )
                    raw_docs.append((document.filename, text))
            else:
                inline = payload.markdown or payload.content
                if inline and inline.strip():
                    raw_docs.append((payload.filename, inline))
        else:
            raw_docs.append((None, raw_body.decode("utf-8", errors="replace")))

    if not raw_docs:
        raw_docs = load_runbook_markdown_files()
    if not raw_docs:
        raise HTTPException(
            status_code=400, detail="No Markdown runbook documents found to ingest."
        )

    parsed_documents = []
    for filename, text in raw_docs:
        try:
            parsed_documents.append(parse_markdown_runbook(text, filename=filename))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        ingested = await runtime.runbooks.ingest_runbooks(parsed_documents)
    except Exception as exc:
        logger.exception("Runbook ingestion failed")
        raise HTTPException(
            status_code=500, detail=f"Runbook ingestion failed: {exc}"
        ) from exc

    results = [
        RunbookIngestResult(
            runbook_id=result.runbook_id,
            chunk_id=result.chunk_id,
            status=result.status,
            is_breaking=result.is_breaking,
            change_type=result.change_type,
            version=result.version,
            content_hash=result.content_hash,
            detail=result.detail,
        )
        for result in ingested
    ]
    return RunbookIngestResponse(
        documents_processed=len(parsed_documents),
        chunks_processed=len(results),
        results=results,
    )


@app.get(
    "/triage/eval-export",
    response_model=list[EvalExportRecord],
    dependencies=[Depends(require_agent_role)],
)
async def export_golden_evals(request: Request) -> list[EvalExportRecord]:
    """Export completed approved and rejected decisions for golden evaluation."""
    runtime = _runtime(request)
    records = await runtime.audit.list_eval_records()
    return [EvalExportRecord(**record) for record in records]


@app.get(
    "/audit/verify-chain",
    response_model=ChainVerification,
    dependencies=[Depends(require_reader_role)],
)
async def verify_audit_chain(request: Request) -> ChainVerification:
    """Verify the tamper-evident hash chain of the approval audit log.

    Declared before ``/audit/{thread_id}`` so it is not captured as a thread id.
    """
    runtime = _runtime(request)
    return ChainVerification(**await runtime.audit.verify_chain())


@app.get(
    "/audit/{thread_id}",
    response_model=list[AuditEntry],
    dependencies=[Depends(require_agent_role)],
)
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


@app.get("/whoami", response_model=WhoamiResponse)
async def whoami(principal: Principal = Depends(authenticate)) -> WhoamiResponse:
    """Identify the caller's credential; used by the dashboard login and CLI checks."""
    return WhoamiResponse(
        key_id=principal.key_id, roles=principal.role_names, kind=principal.kind
    )


@app.get(
    "/approvals",
    response_model=list[AuditEntry],
    dependencies=[Depends(require_reader_role)],
)
async def list_approvals(
    request: Request,
    decision: str | None = Query(
        None, pattern="^(pending|processing|approved|rejected|expired)$"
    ),
    limit: int = Query(50, ge=1, le=200),
) -> list[AuditEntry]:
    """List approval audit records, newest first."""
    runtime = _runtime(request)
    rows = await runtime.audit.list_approvals(decision, limit)
    return [AuditEntry(**row) for row in rows]


@app.get(
    "/evals/scorecard",
    response_model=None,
    dependencies=[Depends(require_reader_role)],
)
async def eval_scorecard() -> JSONResponse:
    """Serve the last recorded evaluation scorecard (``evals/scorecard.json``)."""
    if not SCORECARD_JSON.is_file():
        raise HTTPException(
            status_code=404, detail="No evaluation scorecard has been recorded."
        )
    return JSONResponse(content=json.loads(SCORECARD_JSON.read_text(encoding="utf-8")))


@app.get("/dashboard", include_in_schema=False)
async def dashboard() -> FileResponse:
    """Serve the approval and audit dashboard; its data endpoints stay authenticated."""
    return FileResponse(DASHBOARD_HTML, media_type="text/html", headers=DASHBOARD_HEADERS)


# User sign-in (OpenID Connect): must be declared before the static mount.
app.include_router(oidc_router)


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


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

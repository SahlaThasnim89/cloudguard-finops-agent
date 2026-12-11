"""CloudGuard AI — LangGraph FinOps & incident triage agent.

Orchestrates autonomous cost/log investigation over MCP, runbook retrieval,
structured root-cause proposal (LLM with deterministic fallback), a
Human-in-the-Loop ``interrupt()`` approval gate, and controlled remediation
execution.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, NotRequired, TypedDict

from dotenv import load_dotenv
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import BaseTool
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MCP_SERVER_NAME = "cloudguard"
MCP_TOOL_TIMEOUT_SECONDS = 15.0

load_dotenv(PROJECT_ROOT / ".env")


class TriageState(TypedDict):
    """Shared state passed across the CloudGuard triage workflow nodes."""

    alert: str
    cost_data: NotRequired[dict[str, Any]]
    logs: NotRequired[str]
    runbook_guidance: NotRequired[str]
    root_cause: NotRequired[str]
    target_service: NotRequired[str]
    proposed_action: NotRequired[str]
    approved: NotRequired[bool | None]
    execution_result: NotRequired[str]


class RemediationProposal(BaseModel):
    """Structured root-cause diagnosis and remediation plan."""

    root_cause: str = Field(
        description="Concise technical root cause explaining the cost spike and log errors."
    )
    target_service: str = Field(
        description="Exact worker or service name to pass to remediation tools (e.g. 'embedding-worker')."
    )
    proposed_action: str = Field(
        description="Specific remediation action to present to the operator for approval."
    )


# In-memory runbook knowledge store (replaces pgvector RAG in local/dev mode).
RUNBOOK_STORE: list[dict[str, Any]] = [
    {
        "id": "RB-429-RETRY-LOOP",
        "title": "AWS Bedrock / LLM API HTTP 429 Tight Retry Loop",
        "keywords": (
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
        "guidance": (
            "Runbook RB-429-RETRY-LOOP: When embedding or inference workers hit HTTP 429 "
            "Too Many Requests without exponential backoff/jitter, tight retry loops "
            "amplify token/request spend and saturate Bedrock/API quotas. "
            "Mitigation: Call `restart_worker` on the affected worker service to "
            "reschedule the pod with exponential backoff (base=2s, max=60s, jitter=true) "
            "and throttle-aware rate limiting enabled."
        ),
    },
    {
        "id": "RB-EC2-AUTOSCALE-RUNAWAY",
        "title": "Runaway EC2 / Worker Autoscaling Spike",
        "keywords": (
            "autoscaling",
            "scale out",
            "ec2",
            "cpu",
            "queue depth",
            "dead letter",
        ),
        "guidance": (
            "Runbook RB-EC2-AUTOSCALE-RUNAWAY: Inspect dead-letter queue buildup and "
            "cap max replica count before restarting unhealthy worker tasks."
        ),
    },
    {
        "id": "RB-OOM-CRASHLOOP",
        "title": "Worker OOMKilled / Memory Leak CrashLoop",
        "keywords": (
            "oom",
            "out of memory",
            "exit code 137",
            "crashloop",
            "memory",
        ),
        "guidance": (
            "Runbook RB-OOM-CRASHLOOP: Reduce batch size, verify memory limits, and "
            "restart the affected worker pod to clear leaked buffers."
        ),
    },
]


def _retrieve_runbook_guidance(query: str) -> str:
    """Return the highest-scoring runbook guidance matching the incident query."""
    normalized = query.lower()
    best_entry: dict[str, Any] | None = None
    best_score = 0

    for entry in RUNBOOK_STORE:
        score = sum(1 for kw in entry["keywords"] if kw in normalized)
        if score > best_score:
            best_score = score
            best_entry = entry

    if best_entry is None:
        return (
            "No exact runbook match found. Follow standard incident protocol: "
            "verify telemetry, isolate the failing service, and obtain operator approval "
            "before restarting workloads."
        )
    return str(best_entry["guidance"])


def _create_mcp_client() -> MultiServerMCPClient:
    """Build a stdio MultiServerMCPClient targeting ``python -m app.mcp_server``."""
    command = os.getenv("MCP_SERVER_COMMAND") or sys.executable
    return MultiServerMCPClient(
        {
            MCP_SERVER_NAME: {
                "transport": "stdio",
                "command": command,
                "args": ["-m", "app.mcp_server"],
                "cwd": str(PROJECT_ROOT),
            }
        }
    )


@asynccontextmanager
async def _open_mcp_tools() -> AsyncIterator[dict[str, BaseTool]]:
    """Open a single stdio MCP session and yield its tools keyed by tool name."""
    client = _create_mcp_client()
    async with client.session(MCP_SERVER_NAME) as session:
        tools = await load_mcp_tools(session)
        yield {tool.name: tool for tool in tools}


def _extract_mcp_text(raw_result: Any) -> str:
    """Normalize LangChain MCP tool output (content blocks or string) into plain text."""
    if isinstance(raw_result, str):
        return raw_result
    if isinstance(raw_result, list):
        parts = [
            block["text"]
            for block in raw_result
            if isinstance(block, dict) and block.get("type") == "text" and "text" in block
        ]
        if parts:
            return "\n".join(parts)
    if isinstance(raw_result, dict):
        return json.dumps(raw_result)
    return str(raw_result)


def _parse_mcp_json(raw_result: Any) -> dict[str, Any]:
    """Parse JSON object output returned by an MCP tool."""
    if isinstance(raw_result, dict):
        return raw_result
    text = _extract_mcp_text(raw_result)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {"raw_response": text}
    return parsed if isinstance(parsed, dict) else {"value": parsed}


def _infer_service_name(alert: str, cost_data: dict[str, Any]) -> str:
    """Infer the target worker service name from telemetry hints and alert text."""
    combined = f"{cost_data.get('reason_hint', '')} {alert}".lower()
    # Normalize Kubernetes pod/service suffixes like "embedding-worker-pod" -> "embedding-worker".
    match = re.search(r"([a-z0-9-]+-worker)(?:-pod)?", combined)
    if match:
        return match.group(1)

    services = cost_data.get("services")
    if isinstance(services, list) and services:
        return str(services[0]).lower()
    return "embedding-worker"


def _is_valid_api_key(value: str | None) -> bool:
    """Return True only when an API key is set and not an .env.example placeholder."""
    if not value:
        return False
    stripped = value.strip()
    if not stripped or "..." in stripped or stripped.startswith("your-"):
        return False
    return True


def _get_structured_llm() -> Any | None:
    """Return a structured-output LLM client if a valid provider key is configured."""
    load_dotenv(PROJECT_ROOT / ".env")
    provider = (os.getenv("LLM_PROVIDER") or "").strip().lower()
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    openai_key = os.getenv("OPENAI_API_KEY")

    use_anthropic = (
        provider == "anthropic" and _is_valid_api_key(anthropic_key)
    ) or (not provider and _is_valid_api_key(anthropic_key))
    if use_anthropic:
        from langchain_anthropic import ChatAnthropic

        model = os.getenv("LLM_MODEL") or "claude-sonnet-4-5"
        return ChatAnthropic(model=model, temperature=0).with_structured_output(
            RemediationProposal
        )

    use_openai = (
        provider == "openai" and _is_valid_api_key(openai_key)
    ) or (not provider and _is_valid_api_key(openai_key))
    if use_openai:
        from langchain_openai import ChatOpenAI

        default_model = "gpt-4o-mini"
        env_model = os.getenv("LLM_MODEL") or default_model
        # Avoid sending a Claude model name to OpenAI if .env only overrode the key.
        model = default_model if env_model.startswith("claude-") else env_model
        return ChatOpenAI(model=model, temperature=0).with_structured_output(
            RemediationProposal
        )

    return None


def _deterministic_proposal(state: TriageState) -> RemediationProposal:
    """Build a deterministic remediation proposal when no LLM API key is configured."""
    cost_data = state.get("cost_data") or {}
    logs = state.get("logs") or ""
    alert = state.get("alert") or ""
    target_service = _infer_service_name(alert, cost_data)

    normal_cost = cost_data.get("normal_daily_cost_usd")
    current_cost = cost_data.get("current_daily_cost_usd")
    cost_summary = (
        f"driving daily spend from ${normal_cost} to ${current_cost}"
        if normal_cost is not None and current_cost is not None
        else "causing elevated cloud spend"
    )

    if "429" in logs or "retry loop" in logs.lower() or "throttle" in logs.lower():
        root_cause = (
            f"{target_service} is trapped in an unthrottled HTTP 429 retry loop "
            f"(no exponential backoff or jitter configured), {cost_summary}."
        )
        proposed_action = (
            f"Execute restart_worker(service_name='{target_service}') to reschedule "
            "the worker with exponential backoff (base=2s, max=60s, jitter=true) "
            "and throttle-aware rate limiting."
        )
    else:
        reason_hint = cost_data.get("reason_hint") or "anomalous service behavior"
        root_cause = f"{target_service} exhibited {reason_hint}, {cost_summary}."
        proposed_action = (
            f"Execute restart_worker(service_name='{target_service}') to stabilize "
            "the workload and halt the anomaly."
        )

    return RemediationProposal(
        root_cause=root_cause,
        target_service=target_service,
        proposed_action=proposed_action,
    )


async def triage_node(state: TriageState) -> dict[str, Any]:
    """Gather cost spike telemetry, service logs via MCP, and matching runbook guidance."""
    alert = state["alert"]
    cost_data: dict[str, Any] = {}
    logs = ""

    try:
        async with _open_mcp_tools() as tools:
            cost_tool = tools["get_cost_spike"]
            raw_cost = await asyncio.wait_for(
                cost_tool.ainvoke({}), timeout=MCP_TOOL_TIMEOUT_SECONDS
            )
            cost_data = _parse_mcp_json(raw_cost)

            target_service = _infer_service_name(alert, cost_data)
            logs_tool = tools["get_service_logs"]
            raw_logs = await asyncio.wait_for(
                logs_tool.ainvoke({"service_name": target_service}),
                timeout=MCP_TOOL_TIMEOUT_SECONDS,
            )
            logs = _extract_mcp_text(raw_logs)
    except Exception as exc:
        logger.warning("Degraded MCP telemetry during triage: %s", exc)
        if not cost_data:
            cost_data = {"error": f"Failed to fetch cost spike telemetry: {exc}"}
        if not logs:
            logs = f"ERROR: Failed to fetch service logs via MCP: {exc}"

    runbook_query = f"{alert}\n{cost_data.get('reason_hint', '')}\n{logs}"
    runbook_guidance = _retrieve_runbook_guidance(runbook_query)

    return {
        "cost_data": cost_data,
        "logs": logs,
        "runbook_guidance": runbook_guidance,
    }


async def proposal_node(state: TriageState) -> dict[str, Any]:
    """Synthesize telemetry and runbook guidance into a structured remediation proposal."""
    structured_llm = _get_structured_llm()
    proposal: RemediationProposal | None = None

    if structured_llm is not None:
        prompt = (
            f"Alert: {state.get('alert', '')}\n\n"
            f"Cost Telemetry:\n{json.dumps(state.get('cost_data', {}), indent=2)}\n\n"
            f"Service Logs:\n{state.get('logs', '')}\n\n"
            f"Runbook Guidance:\n{state.get('runbook_guidance', '')}"
        )
        try:
            proposal = await structured_llm.ainvoke(
                [
                    SystemMessage(
                        content=(
                            "You are CloudGuard AI, a senior FinOps and SRE triage agent. "
                            "Analyze the cost telemetry, logs, and runbook guidance to "
                            "produce a concise root_cause, exact target_service name "
                            "(e.g. 'embedding-worker'), and proposed_action."
                        )
                    ),
                    HumanMessage(content=prompt),
                ]
            )
        except Exception as exc:
            logger.warning(
                "LLM structured proposal failed (%s); falling back to deterministic analysis.",
                exc,
            )

    if proposal is None:
        proposal = _deterministic_proposal(state)

    return {
        "root_cause": proposal.root_cause,
        "target_service": proposal.target_service,
        "proposed_action": proposal.proposed_action,
    }


def approval_gate_node(state: TriageState) -> dict[str, Any]:
    """Pause execution via LangGraph interrupt() until an operator approves or rejects."""
    decision = interrupt(
        {
            "message": "Operator approval required before running mutating remediation.",
            "target_service": state.get("target_service", ""),
            "root_cause": state.get("root_cause", ""),
            "proposed_action": state.get("proposed_action", ""),
            "cost_data": state.get("cost_data", {}),
        }
    )

    if isinstance(decision, dict):
        approved = bool(decision.get("approved", False))
    elif isinstance(decision, str):
        approved = decision.strip().lower() in {"true", "yes", "y", "approve", "approved", "1"}
    else:
        approved = bool(decision)

    return {"approved": approved}


async def execute_node(state: TriageState) -> dict[str, Any]:
    """Execute restart_worker via MCP only when operator approval is True."""
    if state.get("approved") is not True:
        return {"execution_result": "Remediation rejected by operator"}

    target_service = state.get("target_service") or _infer_service_name(
        state.get("alert", ""), state.get("cost_data") or {}
    )
    async with _open_mcp_tools() as tools:
        restart_tool = tools["restart_worker"]
        raw_result = await asyncio.wait_for(
            restart_tool.ainvoke({"service_name": target_service}),
            timeout=MCP_TOOL_TIMEOUT_SECONDS,
        )
    return {"execution_result": _extract_mcp_text(raw_result)}


def build_graph(checkpointer: BaseCheckpointSaver[Any] | None = None):
    """Build and compile the CloudGuard AI triage StateGraph."""
    builder = StateGraph(TriageState)
    builder.add_node("triage", triage_node)
    builder.add_node("proposal", proposal_node)
    builder.add_node("approval_gate", approval_gate_node)
    builder.add_node("execute", execute_node)

    builder.add_edge(START, "triage")
    builder.add_edge("triage", "proposal")
    builder.add_edge("proposal", "approval_gate")
    builder.add_edge("approval_gate", "execute")
    builder.add_edge("execute", END)

    return builder.compile(checkpointer=checkpointer or InMemorySaver())


graph = build_graph()


async def _smoke_test() -> None:
    """Run the triage graph up to the HITL interrupt pause and print state."""
    config = {"configurable": {"thread_id": "smoke-test-1"}}
    result = await graph.ainvoke(
        {"alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"},
        config=config,
    )
    snapshot = await graph.aget_state(config)

    print("=== Graph Paused at Interrupt ===")
    print("Next node(s):", snapshot.next)
    print("Target service:", result.get("target_service"))
    print("Root cause:", result.get("root_cause"))
    print("Proposed action:", result.get("proposed_action"))
    print("Runbook guidance:", result.get("runbook_guidance"))
    print("Interrupt payload:", result.get("__interrupt__"))


if __name__ == "__main__":
    asyncio.run(_smoke_test())

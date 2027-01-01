"""In-process test doubles shared by the unit and integration tests.

``FakeMCPTool`` stands in for the LangChain MCP tools so the triage graph can
be exercised end to end without spawning the stdio MCP server subprocess.
"""

from __future__ import annotations

import asyncio
from typing import Any

MOCK_COST_DATA: dict[str, Any] = {
    "provider": "AWS",
    "services": ["Bedrock", "EC2"],
    "window_hours": 24,
    "normal_daily_cost_usd": 45.0,
    "current_daily_cost_usd": 310.0,
    "spike_multiplier": 6.9,
    "currency": "USD",
    "reason_hint": "High retry loop on embedding-worker-pod",
    "detected_at": "2026-12-11T18:05:00Z",
}

MOCK_LOGS = (
    "[embedding-worker] WARN bedrock.embed invoke failed: "
    "HTTP 429 Too Many Requests (throttle quota exceeded)\n"
    "[embedding-worker] ERROR no backoff/jitter configured, retrying in tight loop"
)

TOOL_NAMES = ("get_cost_spike", "get_service_logs", "restart_worker")


class FakeMCPTool:
    """In-process stand-in for a LangChain MCP tool.

    Behaviour is driven by the shared ``responses`` state:

    * ``cost_data`` / ``logs`` — values returned by the read-only tools
    * ``restart_delay`` — seconds ``restart_worker`` takes to return
    * ``restart_error`` — exception raised by ``restart_worker`` before the
      call is recorded, simulating a worker crash mid-execution
    """

    def __init__(
        self,
        name: str,
        calls: list[tuple[str, dict[str, Any]]],
        responses: dict[str, Any],
    ) -> None:
        self.name = name
        self._calls = calls
        self._responses = responses

    async def ainvoke(self, args: dict[str, Any]) -> Any:
        if self.name == "get_cost_spike":
            self._calls.append((self.name, dict(args)))
            return dict(self._responses["cost_data"])
        if self.name == "get_service_logs":
            self._calls.append((self.name, dict(args)))
            return self._responses["logs"]
        if self.name == "restart_worker":
            error = self._responses.get("restart_error")
            if error:
                raise error
            delay = float(self._responses.get("restart_delay", 0) or 0)
            if delay:
                await asyncio.sleep(delay)
            self._calls.append((self.name, dict(args)))
            service = args.get("service_name", "")
            return f"Successfully restarted {service}: pod rescheduled."
        raise AssertionError(f"Unexpected MCP tool call: {self.name}")


def default_mcp_state() -> dict[str, Any]:
    """Fresh mutable telemetry state for a set of fake tools."""
    return {
        "cost_data": dict(MOCK_COST_DATA),
        "logs": MOCK_LOGS,
        "restart_delay": 0,
        "restart_error": None,
    }


def fake_tool_set(
    calls: list[tuple[str, dict[str, Any]]], state: dict[str, Any]
) -> dict[str, FakeMCPTool]:
    """Build one fake tool per registered MCP tool name."""
    return {name: FakeMCPTool(name, calls, state) for name in TOOL_NAMES}

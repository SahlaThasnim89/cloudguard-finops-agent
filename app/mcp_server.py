"""CloudGuard AI — MCP tool server.

Exposes cloud telemetry (billing anomalies, service logs) and remediation
actions to the LangGraph agent via the Model Context Protocol (MCP).

All data is realistic MOCK data so the agent can be developed and demoed
without touching a real cloud account. Swap the function bodies for real
AWS/GCP SDK calls to go to production — the tool schemas stay identical.

Run directly to start the server over stdio transport:

    python -m app.mcp_server
"""

from mcp.server.fastmcp import FastMCP

from app.config import get_allowed_services

mcp: FastMCP = FastMCP("cloudguard-mcp-server")


@mcp.tool()
def get_cost_spike() -> dict:
    """Detect anomalous cloud spend over the last 24 hours.

    Returns the affected service, baseline vs. current daily cost,
    and a hint about the likely trigger for root-cause analysis.
    """
    return {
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


@mcp.tool()
def get_service_logs(service_name: str) -> str:
    """Fetch recent error logs for the given cloud service.

    Args:
        service_name: Name of the service to inspect (e.g. "embedding-worker").

    Returns:
        A multi-line log excerpt showing the failure signature.
    """
    return (
        f"[{service_name}] 2026-12-11T17:58:12Z INFO  worker started, "
        "poll_interval=2s\n"
        f"[{service_name}] 2026-12-11T17:58:44Z WARN  bedrock.embed invoke "
        "failed: HTTP 429 Too Many Requests (throttle quota exceeded)\n"
        f"[{service_name}] 2026-12-11T17:58:44Z INFO  retry attempt=1 "
        "delay=0.1s\n"
        f"[{service_name}] 2026-12-11T17:58:45Z WARN  bedrock.embed invoke "
        "failed: HTTP 429 Too Many Requests (throttle quota exceeded)\n"
        f"[{service_name}] 2026-12-11T17:58:45Z INFO  retry attempt=2 "
        "delay=0.1s\n"
        f"[{service_name}] 2026-12-11T17:58:46Z ERROR bedrock.embed invoke "
        "failed after max_attempts=50: HTTP 429 Too Many Requests — "
        "no backoff/jitter configured, retrying in tight loop\n"
        f"[{service_name}] 2026-12-11T17:58:46Z INFO  requeueing batch "
        "(infinite retry loop detected, 4,120 requests/min)"
    )


@mcp.tool()
def restart_worker(service_name: str) -> str:
    """Restart the worker service with exponential backoff enabled.

    WARNING: This is a mutating, high-impact action. Per ARCHITECTURE.md,
    it must only be invoked after a Human-in-the-Loop approval gate. The
    service name is also validated against the ALLOWED_SERVICES allowlist.

    Args:
        service_name: Name of the service to restart.

    Returns:
        Confirmation string describing the restart outcome.

    Raises:
        ValueError: If the service is not on the remediation allowlist.
    """
    allowed = get_allowed_services()
    normalized = service_name.strip().lower()
    if normalized not in allowed:
        raise ValueError(
            f"Service '{service_name}' is not in ALLOWED_SERVICES "
            f"({sorted(allowed)}); refusing remediation."
        )
    return (
        f"Successfully restarted {normalized}: pod rescheduled, "
        "exponential backoff (base=2s, max=60s, jitter=true) enabled, "
        "throttle-aware rate limiter applied."
    )


if __name__ == "__main__":
    # stdio is the default transport — safe to run standalone for testing
    # with the MCP Inspector:  npx @modelcontextprotocol/inspector python -m app.mcp_server
    mcp.run()

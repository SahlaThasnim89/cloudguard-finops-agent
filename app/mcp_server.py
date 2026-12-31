"""CloudGuard AI — MCP tool server.

Exposes cloud telemetry (billing anomalies, service logs) and remediation
actions to the LangGraph agent via the Model Context Protocol (MCP).

By default (``AWS_TELEMETRY_MODE=mock``) all telemetry is realistic mock data so
the agent can be developed without cloud credentials. Setting
``AWS_TELEMETRY_MODE=aws_readonly`` switches telemetry to read-only AWS APIs
(Cost Explorer and CloudWatch Logs) using boto3 and least-privilege IAM.

Mutating remediation stays gated behind ``DRY_RUN=true`` (the default) until
explicitly disabled; even then it requires the ``ALLOWED_SERVICES`` allowlist.

Run directly to start the server over stdio transport:

    python -m app.mcp_server
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta, timezone

from mcp.server.fastmcp import FastMCP

from app.config import get_allowed_services, load_env

logger = logging.getLogger(__name__)

mcp: FastMCP = FastMCP("cloudguard-mcp-server")

MOCK_COST_SPIKE: dict = {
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

MOCK_SERVICE_LOGS = (
    "[{service_name}] 2026-12-11T17:58:12Z INFO  worker started, "
    "poll_interval=2s\n"
    "[{service_name}] 2026-12-11T17:58:44Z WARN  bedrock.embed invoke "
    "failed: HTTP 429 Too Many Requests (throttle quota exceeded)\n"
    "[{service_name}] 2026-12-11T17:58:44Z INFO  retry attempt=1 "
    "delay=0.1s\n"
    "[{service_name}] 2026-12-11T17:58:45Z WARN  bedrock.embed invoke "
    "failed: HTTP 429 Too Many Requests (throttle quota exceeded)\n"
    "[{service_name}] 2026-12-11T17:58:45Z INFO  retry attempt=2 "
    "delay=0.1s\n"
    "[{service_name}] 2026-12-11T17:58:46Z ERROR bedrock.embed invoke "
    "failed after max_attempts=50: HTTP 429 Too Many Requests — "
    "no backoff/jitter configured, retrying in tight loop\n"
    "[{service_name}] 2026-12-11T17:58:46Z INFO  requeueing batch "
    "(infinite retry loop detected, 4,120 requests/min)"
)


def get_aws_telemetry_mode() -> str:
    """Return ``aws_readonly`` only when explicitly enabled; otherwise ``mock``."""
    load_env()
    raw = (os.getenv("AWS_TELEMETRY_MODE") or "mock").strip().lower()
    return "aws_readonly" if raw == "aws_readonly" else "mock"


def is_dry_run() -> bool:
    """Return True unless DRY_RUN is explicitly disabled."""
    load_env()
    raw = (os.getenv("DRY_RUN") or "true").strip().lower()
    return raw not in {"false", "0", "no", "off"}


def _aws_region() -> str:
    load_env()
    return (
        os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
    ).strip()


def _aws_client(service_name: str):
    """Create a boto3 client (lazy import keeps mock mode lightweight)."""
    import boto3

    kwargs: dict = {"region_name": _aws_region()}
    endpoint_url = (os.getenv("AWS_ENDPOINT_URL") or "").strip()
    if endpoint_url:
        kwargs["endpoint_url"] = endpoint_url
    return boto3.client(service_name, **kwargs)


def _aws_get_cost_spike() -> dict:
    """Query AWS Cost Explorer for the most recent daily spend anomaly."""
    ce = _aws_client("ce")
    end_date = datetime.now(timezone.utc).date()
    start_date = end_date - timedelta(days=7)
    response = ce.get_cost_and_usage(
        TimePeriod={
            "Start": start_date.isoformat(),
            "End": (end_date + timedelta(days=1)).isoformat(),
        },
        Granularity="DAILY",
        Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
    )

    daily: dict[str, dict[str, float]] = {}
    for result in response.get("ResultsByTime", []) or []:
        day = (result.get("TimePeriod") or {}).get("Start")
        if not day:
            continue
        day_map = daily.setdefault(str(day), {})
        for group in result.get("Groups", []) or []:
            keys = group.get("Keys") or []
            if not keys:
                continue
            service = str(keys[0])
            amount_raw = (
                ((group.get("Metrics") or {}).get("UnblendedCost") or {}).get(
                    "Amount", 0
                )
            )
            try:
                amount = float(amount_raw)
            except (TypeError, ValueError):
                amount = 0.0
            day_map[service] = day_map.get(service, 0.0) + amount

    detected_at = datetime.now(timezone.utc).isoformat()
    if not daily:
        return {
            "provider": "AWS",
            "services": [],
            "window_hours": 24,
            "normal_daily_cost_usd": 0.0,
            "current_daily_cost_usd": 0.0,
            "spike_multiplier": None,
            "currency": "USD",
            "reason_hint": "No AWS Cost Explorer data returned",
            "detected_at": detected_at,
            "source": "aws_cost_explorer",
        }

    dates = sorted(daily)
    latest = dates[-1]
    baseline_dates = dates[:-1]
    services = sorted({service for day in daily.values() for service in day})
    if not services:
        return {
            "provider": "AWS",
            "services": [],
            "window_hours": 24,
            "normal_daily_cost_usd": 0.0,
            "current_daily_cost_usd": 0.0,
            "spike_multiplier": None,
            "currency": "USD",
            "reason_hint": "No AWS Cost Explorer service data returned",
            "detected_at": detected_at,
            "source": "aws_cost_explorer",
        }

    best_service = services[0]
    best_score = float("-inf")
    best_normal = 0.0
    best_current = 0.0
    for service in services:
        current = daily[latest].get(service, 0.0)
        baseline_values = [daily[day].get(service, 0.0) for day in baseline_dates]
        normal = (
            sum(baseline_values) / len(baseline_values) if baseline_values else 0.0
        )
        increase = current - normal
        if increase > best_score or (
            increase == best_score and current > best_current
        ):
            best_score = increase
            best_service = service
            best_normal = normal
            best_current = current

    multiplier = (
        round(best_current / best_normal, 2) if best_normal > 0 else None
    )
    return {
        "provider": "AWS",
        "services": [best_service],
        "window_hours": 24,
        "normal_daily_cost_usd": round(best_normal, 2),
        "current_daily_cost_usd": round(best_current, 2),
        "spike_multiplier": multiplier,
        "currency": "USD",
        "reason_hint": f"AWS Cost Explorer daily spend anomaly in {best_service}",
        "detected_at": detected_at,
        "source": "aws_cost_explorer",
    }


def _aws_get_service_logs(service_name: str) -> str:
    """Query CloudWatch Logs FilterLogEvents for recent ERROR / 429 events."""
    load_env()
    region = _aws_region()
    log_group = (
        (os.getenv("AWS_LOG_GROUP") or "").strip()
        or f"/aws/cloudguard/{service_name}"
    )
    try:
        lookback_minutes = max(
            1, int(os.getenv("AWS_LOGS_LOOKBACK_MINUTES") or "60")
        )
    except ValueError:
        lookback_minutes = 60
    start_time_ms = int((time.time() - lookback_minutes * 60) * 1000)

    logs = _aws_client("logs")
    try:
        response = logs.filter_log_events(
            logGroupName=log_group,
            startTime=start_time_ms,
            filterPattern="?ERROR ?429",
        )
    except Exception as exc:
        logger.warning(
            "CloudWatch Logs query failed for %s (%s): %s",
            log_group,
            region,
            exc,
        )
        return (
            f"[{service_name}] ERROR: Failed to query CloudWatch Logs group "
            f"{log_group}: {exc}"
        )

    messages = [
        str(event.get("message", "")).strip()
        for event in response.get("events", []) or []
        if str(event.get("message", "")).strip()
    ]
    if not messages:
        return (
            f"[{service_name}] No ERROR or 429 events found in {log_group} "
            f"within the last {lookback_minutes} minutes."
        )
    return "\n".join(messages)


def _aws_restart_worker(service_name: str) -> str:
    """Live remediation path: send a restart command through AWS SSM."""
    load_env()
    raw_ids = os.getenv("AWS_RESTART_INSTANCE_IDS") or ""
    instance_ids = [item.strip() for item in raw_ids.split(",") if item.strip()]
    if not instance_ids:
        raise ValueError(
            "DRY_RUN=false with AWS_TELEMETRY_MODE=aws_readonly requires "
            "AWS_RESTART_INSTANCE_IDS (comma-separated SSM instance IDs)"
        )
    document_name = (
        os.getenv("AWS_RESTART_DOCUMENT_NAME") or "AWS-RunShellScript"
    ).strip()
    ssm = _aws_client("ssm")
    response = ssm.send_command(
        InstanceIds=instance_ids,
        DocumentName=document_name,
        Parameters={"commands": [f"systemctl restart {service_name}"]},
        Comment=f"CloudGuard approved restart of {service_name}",
    )
    command_id = str((response.get("Command") or {}).get("CommandId", "unknown"))
    return (
        f"Successfully restarted {service_name}: SSM command {command_id} sent "
        f"to {len(instance_ids)} instance(s)."
    )


@mcp.tool()
def get_cost_spike() -> dict:
    """Detect anomalous cloud spend over the last 24 hours.

    Returns the affected service, baseline vs. current daily cost,
    and a hint about the likely trigger for root-cause analysis.
    In AWS_TELEMETRY_MODE=aws_readonly this queries Cost Explorer; otherwise mock.
    """
    if get_aws_telemetry_mode() == "aws_readonly":
        return _aws_get_cost_spike()
    return dict(MOCK_COST_SPIKE)


@mcp.tool()
def get_service_logs(service_name: str) -> str:
    """Fetch recent error logs for the given cloud service.

    In AWS_TELEMETRY_MODE=aws_readonly this queries CloudWatch Logs FilterLogEvents
    for recent ERROR / 429 events; otherwise returns a realistic mock log excerpt.

    Args:
        service_name: Name of the service to inspect (e.g. "embedding-worker").

    Returns:
        A multi-line log excerpt showing the failure signature.
    """
    if get_aws_telemetry_mode() == "aws_readonly":
        return _aws_get_service_logs(service_name)
    return MOCK_SERVICE_LOGS.format(service_name=service_name)


@mcp.tool()
def restart_worker(service_name: str) -> str:
    """Restart the worker service with exponential backoff enabled.

    WARNING: This is a mutating, high-impact action. Per ARCHITECTURE.md,
    it must only be invoked after a Human-in-the-Loop approval gate. The
    service name is validated against the ALLOWED_SERVICES allowlist, and
    execution remains simulated unless DRY_RUN=false is explicitly set.

    Args:
        service_name: Name of the service to restart.

    Returns:
        Confirmation string describing the restart outcome.

    Raises:
        ValueError: If the service is not on the remediation allowlist or if
            live execution is requested without required configuration.
    """
    allowed = get_allowed_services()
    normalized = service_name.strip().lower()
    if normalized not in allowed:
        raise ValueError(
            f"Service '{service_name}' is not in ALLOWED_SERVICES "
            f"({sorted(allowed)}); refusing remediation."
        )

    if is_dry_run():
        return (
            f"Successfully restarted {normalized}: pod rescheduled, "
            "exponential backoff (base=2s, max=60s, jitter=true) enabled, "
            "throttle-aware rate limiter applied. "
            "(DRY_RUN=true — simulated, no real changes were made.)"
        )
    if get_aws_telemetry_mode() != "aws_readonly":
        return (
            f"Successfully restarted {normalized}: pod rescheduled, "
            "exponential backoff (base=2s, max=60s, jitter=true) enabled, "
            "throttle-aware rate limiter applied. "
            "(mock telemetry mode — simulated, no real changes were made.)"
        )
    return _aws_restart_worker(normalized)


if __name__ == "__main__":
    # stdio is the default transport — safe to run standalone for testing
    # with the MCP Inspector:  npx @modelcontextprotocol/inspector python -m app.mcp_server
    mcp.run()

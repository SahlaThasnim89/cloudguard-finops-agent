"""End-to-end workflow tests for CloudGuard AI using the in-memory runtime.

These tests exercise the FastAPI endpoints through TestClient with:
* DATABASE_URL forced empty so no Postgres/Neon connection is required
* an in-process fake MCP tool layer so no subprocess is spawned
* an in-memory audit store and deterministic runbook fallback
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

import app.agent as agent_module
import app.main as main_module
import app.mcp_server as mcp_server_module
import app.slack as slack_module
from app.runbooks import InMemoryRunbooks

API_KEY = "test-cloudguard-key"
AUTH_HEADERS = {"X-API-Key": API_KEY}
APPROVER_ID = "oncall@example.com"
APPROVER_HEADERS = {**AUTH_HEADERS, "X-Approver-Id": APPROVER_ID}
DEFAULT_ALERT = "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"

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


class FakeMCPTool:
    """In-process stand-in for a LangChain MCP tool."""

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
        self._calls.append((self.name, dict(args)))
        if self.name == "get_cost_spike":
            return dict(self._responses["cost_data"])
        if self.name == "get_service_logs":
            return self._responses["logs"]
        if self.name == "restart_worker":
            delay = float(self._responses.get("restart_delay", 0) or 0)
            if delay:
                await asyncio.sleep(delay)
            service = args.get("service_name", "")
            return f"Successfully restarted {service}: pod rescheduled."
        raise AssertionError(f"Unexpected MCP tool call: {self.name}")


@pytest.fixture
def mcp_state() -> dict[str, Any]:
    """Mutable telemetry responses returned by the fake MCP tools."""
    return {
        "cost_data": dict(MOCK_COST_DATA),
        "logs": MOCK_LOGS,
        "restart_delay": 0,
    }


@pytest.fixture
def mcp_calls(
    monkeypatch: pytest.MonkeyPatch, mcp_state: dict[str, Any]
) -> list[tuple[str, dict[str, Any]]]:
    """Patch the MCP session opener with in-process tools and record calls."""
    calls: list[tuple[str, dict[str, Any]]] = []

    @asynccontextmanager
    async def fake_open_mcp_tools():
        yield {
            name: FakeMCPTool(name, calls, mcp_state)
            for name in ("get_cost_spike", "get_service_logs", "restart_worker")
        }

    monkeypatch.setattr(agent_module, "_open_mcp_tools", fake_open_mcp_tools)
    return calls


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> TestClient:
    """TestClient backed by the deterministic in-memory runtime."""
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("CLOUDGUARD_API_KEY", API_KEY)
    monkeypatch.setenv(
        "ALLOWED_SERVICES", "embedding-worker,billing-sync-worker,api-gateway"
    )
    monkeypatch.setenv("SLACK_BOT_TOKEN", "")
    monkeypatch.setenv("SLACK_APPROVAL_CHANNEL", "")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "")
    monkeypatch.setenv("AWS_TELEMETRY_MODE", "mock")
    monkeypatch.setenv("DRY_RUN", "true")
    with TestClient(main_module.app) as test_client:
        yield test_client


def _start_triage(client: TestClient, alert: str = DEFAULT_ALERT) -> dict[str, Any]:
    response = client.post("/triage", headers=AUTH_HEADERS, json={"alert": alert})
    assert response.status_code == 200, response.text
    return response.json()


def _simulate_chunk_update(
    monkeypatch: pytest.MonkeyPatch,
    transform: Callable[[str], str],
    change_type: str = "minor",
) -> None:
    """Patch get_chunk so the pinned chunk appears edited after triage."""
    original_get_chunk = InMemoryRunbooks.get_chunk

    async def drifted_get_chunk(
        self: InMemoryRunbooks, chunk_id: str
    ) -> Any:
        match = await original_get_chunk(self, chunk_id)
        if match is None:
            return None
        new_content = transform(match.content)
        return replace(
            match,
            content=new_content,
            content_hash=hashlib.sha256(new_content.encode("utf-8")).hexdigest(),
            version=(match.version or 1) + 1,
            change_type=change_type,
        )

    monkeypatch.setattr(InMemoryRunbooks, "get_chunk", drifted_get_chunk)


def test_triage_pauses_at_interrupt_with_runbook_and_expiry(client: TestClient) -> None:
    data = _start_triage(client)

    assert data["status"] == "awaiting_approval"
    assert data["runbook_id"] == "RB-429-RETRY-LOOP"
    assert data["chunk_id"] == "RB-429-RETRY-LOOP::chunk-00"
    assert data["runbook_passage"]
    assert data["runbook_is_stale"] is False
    assert data["staleness_warning"] is None
    assert data["runbook_version"] == 1
    assert data["runbook_content_hash"]
    assert data["last_verified_at"]

    expires_at = datetime.fromisoformat(data["expires_at"])
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    assert expires_at > datetime.now(timezone.utc)

    runtime = client.app.state.runtime
    config = {"configurable": {"thread_id": data["thread_id"]}}
    snapshot = asyncio.run(runtime.graph.aget_state(config))
    assert snapshot.interrupts, "graph should be paused at interrupt()"

    payload = snapshot.interrupts[0].value
    assert payload["runbook_id"] == data["runbook_id"]
    assert payload["chunk_id"] == data["chunk_id"]
    assert payload["runbook_passage"] == data["runbook_passage"]
    assert payload["runbook_is_stale"] == data["runbook_is_stale"]
    assert payload["runbook_version"] == data["runbook_version"]
    assert payload["runbook_content_hash"] == data["runbook_content_hash"]
    assert payload["last_verified_at"] == data["last_verified_at"]
    assert payload["staleness_warning"] == data["staleness_warning"]
    assert payload["expires_at"] == data["expires_at"]

    audit = asyncio.run(runtime.audit.get_approval(data["thread_id"]))
    assert audit is not None
    assert audit["decision"] == "pending"
    assert audit["runbook_is_stale"] is False
    assert audit["runbook_version"] == 1
    assert audit["runbook_content_hash"] == data["runbook_content_hash"]
    assert audit["last_verified_at"] == data["last_verified_at"]
    assert audit["staleness_warning"] is None


def test_stale_runbook_flags_warning(
    client: TestClient, mcp_state: dict[str, Any]
) -> None:
    mcp_state["logs"] = (
        "[embedding-worker] ERROR Worker OOMKilled: out of memory, "
        "exit code 137, crashloop\n"
        "[embedding-worker] ERROR memory usage exceeded limit; container restarting"
    )

    data = _start_triage(client, alert="Worker pod OOMKilled in crashloop")

    assert data["runbook_id"] == "RB-OOM-CRASHLOOP"
    assert data["runbook_is_stale"] is True
    assert data["staleness_warning"] is not None
    assert "stale runbook warning" in data["staleness_warning"].lower()
    assert data["runbook_version"] == 1
    assert data["runbook_content_hash"]
    assert data["last_verified_at"]

    runtime = client.app.state.runtime
    config = {"configurable": {"thread_id": data["thread_id"]}}
    snapshot = asyncio.run(runtime.graph.aget_state(config))
    assert snapshot.interrupts
    payload = snapshot.interrupts[0].value
    assert payload["runbook_is_stale"] is True
    assert payload["staleness_warning"] == data["staleness_warning"]
    assert payload["runbook_version"] == data["runbook_version"]
    assert payload["runbook_content_hash"] == data["runbook_content_hash"]
    assert payload["last_verified_at"] == data["last_verified_at"]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["runbook_is_stale"] is True
    assert audit["staleness_warning"] == data["staleness_warning"]
    assert audit["runbook_version"] == data["runbook_version"]
    assert audit["runbook_content_hash"] == data["runbook_content_hash"]
    assert audit["last_verified_at"] == data["last_verified_at"]


def test_approve_executes_restart_worker_once(
    client: TestClient, mcp_calls: list[tuple[str, dict[str, Any]]]
) -> None:
    data = _start_triage(client)

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={
            "thread_id": data["thread_id"],
            "approved": True,
            # Body identity must be ignored in favor of X-Approver-Id.
            "approver_id": "spoofed-body-user",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "completed"
    assert body["approved"] is True
    assert "Successfully restarted embedding-worker" in body["execution_result"]

    restart_calls = [call for call in mcp_calls if call[0] == "restart_worker"]
    assert restart_calls == [("restart_worker", {"service_name": "embedding-worker"})]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "approved"
    assert audit["approver_id"] == APPROVER_ID


def test_reject_skips_mcp_and_logs_rejected(
    client: TestClient, mcp_calls: list[tuple[str, dict[str, Any]]]
) -> None:
    data = _start_triage(client)

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": False},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "rejected"
    assert body["approved"] is False
    assert body["execution_result"] == "Remediation rejected by operator"

    assert not [call for call in mcp_calls if call[0] == "restart_worker"]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "rejected"
    assert audit["approver_id"] == APPROVER_ID
    assert audit["execution_result"] == "Remediation rejected by operator"


def test_minor_chunk_typo_drift_allows_execution(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    _simulate_chunk_update(
        monkeypatch,
        lambda content: content.replace("throttle-aware", "throttle aware"),
        change_type="minor",
    )
    data = _start_triage(client)

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "completed"
    assert "Minor runbook drift allowed" in body["execution_result"]
    assert "Successfully restarted embedding-worker" in body["execution_result"]
    assert body["drift_reason"]
    assert "minor" in body["drift_reason"].lower()

    restart_calls = [call for call in mcp_calls if call[0] == "restart_worker"]
    assert len(restart_calls) == 1

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "approved"
    assert audit["drift_reason"] == body["drift_reason"]
    assert "Minor runbook drift allowed" in audit["execution_result"]


def test_breaking_chunk_drift_blocks_execution_with_409(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    _simulate_chunk_update(
        monkeypatch,
        lambda content: content.replace("base=2s, max=60s", "base=5s, max=60s").replace(
            "restart_worker", "delete_worker"
        ),
        change_type="minor",
    )
    data = _start_triage(client)

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert response.status_code == 409, response.text
    body = response.json()
    assert body["status"] == "aborted_drift"
    assert body["drift_reason"]
    assert "breaking" in body["drift_reason"].lower()
    assert "Trigger a fresh /triage run" in body["execution_result"]
    assert "numeric thresholds" in body["drift_reason"]
    assert "CLI/tool commands" in body["drift_reason"]

    assert not [call for call in mcp_calls if call[0] == "restart_worker"]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "approved"
    assert audit["drift_reason"] == body["drift_reason"]
    assert audit["execution_result"].startswith("Aborted:")


def test_recovered_service_aborts_execution_with_409(
    client: TestClient,
    mcp_state: dict[str, Any],
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    data = _start_triage(client)
    mcp_state["logs"] = (
        "[embedding-worker] INFO 2026-12-31T09:00:00Z service recovered, "
        "all clear, no errors detected"
    )

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert response.status_code == 409, response.text
    body = response.json()
    assert body["status"] == "aborted_drift"
    assert "recovered" in body["drift_reason"].lower()
    assert "Trigger a fresh /triage run" in body["execution_result"]

    assert not [call for call in mcp_calls if call[0] == "restart_worker"]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["drift_reason"] == body["drift_reason"]
    assert audit["execution_result"].startswith("Aborted:")


def test_expired_approval_returns_410_gone(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    expired_at = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    monkeypatch.setattr(main_module, "compute_expires_at", lambda: expired_at)

    data = _start_triage(client)
    assert data["expires_at"] == expired_at

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert response.status_code == 410
    assert "expired" in response.json()["detail"].lower()

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "expired"
    assert audit["approver_id"] == APPROVER_ID


def test_api_key_and_approver_headers_are_enforced(client: TestClient) -> None:
    payload = {"alert": DEFAULT_ALERT}

    # Missing / invalid X-API-Key -> 401 on all protected endpoints.
    assert client.post("/triage", json=payload).status_code == 401
    assert (
        client.post(
            "/triage", headers={"X-API-Key": "wrong-key"}, json=payload
        ).status_code
        == 401
    )
    assert client.get("/triage/eval-export").status_code == 401
    assert client.get("/audit/nonexistent").status_code == 401

    # /health remains unauthenticated.
    assert client.get("/health").status_code == 200

    # Valid API key but missing X-Approver-Id -> 400 on approval.
    data = _start_triage(client)
    response = client.post(
        "/triage/approve",
        headers=AUTH_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert response.status_code == 400
    assert "X-Approver-Id" in response.json()["detail"]


def test_unapproved_service_is_blocked_by_allowlist(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    monkeypatch.setattr(
        agent_module, "_infer_service_name", lambda alert, cost_data: "rogue-service"
    )

    data = _start_triage(client)
    assert data["target_service"] == "rogue-service"

    response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "completed"
    assert body["execution_result"].startswith("Blocked:")
    assert "rogue-service" in body["execution_result"]
    assert not [call for call in mcp_calls if call[0] == "restart_worker"]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "approved"
    assert "Blocked:" in audit["execution_result"]


def test_restart_worker_tool_enforces_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALLOWED_SERVICES", "embedding-worker")
    from app.mcp_server import restart_worker

    assert "Successfully restarted embedding-worker" in restart_worker(
        "embedding-worker"
    )
    with pytest.raises(ValueError, match="ALLOWED_SERVICES"):
        restart_worker("rogue-service")


def test_concurrent_approvals_execute_once_and_second_gets_409(
    client: TestClient,
    mcp_state: dict[str, Any],
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    data = _start_triage(client)
    mcp_state["restart_delay"] = 0.1
    payload = {"thread_id": data["thread_id"], "approved": True}

    def call_approve():
        return client.post(
            "/triage/approve", headers=APPROVER_HEADERS, json=payload
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = [future.result() for future in [pool.submit(call_approve) for _ in range(2)]]

    status_codes = sorted(response.status_code for response in responses)
    assert status_codes == [200, 409], [
        (response.status_code, response.text) for response in responses
    ]

    conflict = next(
        response for response in responses if response.status_code == 409
    )
    assert conflict.json()["detail"] == "Approval already claimed or processed"

    success = next(
        response for response in responses if response.status_code == 200
    )
    assert success.json()["status"] == "completed"

    restart_calls = [call for call in mcp_calls if call[0] == "restart_worker"]
    assert len(restart_calls) == 1

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "approved"


SLACK_SECRET = "test-slack-signing-secret"


def _slack_payload(
    thread_id: str,
    *,
    action_id: str = "approve_remediation",
    user_id: str = "U12345",
    username: str = "sahla",
) -> dict[str, Any]:
    return {
        "type": "block_actions",
        "user": {"id": user_id, "username": username},
        "actions": [{"action_id": action_id, "value": thread_id}],
        "response_url": "https://hooks.slack.test/commands/123",
    }


def _slack_form_body(payload: dict[str, Any]) -> str:
    return urlencode({"payload": json.dumps(payload)})


def _slack_signature(body: str, timestamp: int) -> str:
    base = f"v0:{timestamp}:{body}".encode("utf-8")
    return "v0=" + hmac.new(
        SLACK_SECRET.encode("utf-8"), base, hashlib.sha256
    ).hexdigest()


def _slack_headers(body: str, timestamp: int, signature: str | None = None) -> dict[str, str]:
    return {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Slack-Request-Timestamp": str(timestamp),
        "X-Slack-Signature": signature or _slack_signature(body, timestamp),
    }


def test_slack_approval_notification_contains_block_kit_actions(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[dict[str, Any]] = []

    async def fake_send(**kwargs: Any) -> dict[str, Any]:
        sent.append(kwargs)
        return {"ok": True, "ts": "1.1"}

    monkeypatch.setattr(slack_module, "send_approval_request", fake_send)
    data = _start_triage(client)

    assert len(sent) == 1
    payload = sent[0]
    assert payload["thread_id"] == data["thread_id"]
    assert payload["target_service"] == "embedding-worker"
    assert payload["runbook_id"] == "RB-429-RETRY-LOOP"
    assert payload["chunk_id"] == "RB-429-RETRY-LOOP::chunk-00"
    assert payload["expires_at"] == data["expires_at"]

    blocks = slack_module.build_approval_blocks(**payload)
    actions_block = next(block for block in blocks if block["type"] == "actions")
    elements = actions_block["elements"]
    assert [element["action_id"] for element in elements] == [
        "approve_remediation",
        "reject_remediation",
    ]
    assert all(element["value"] == data["thread_id"] for element in elements)
    serialized = json.dumps(blocks)
    assert "Approve Remediation" in serialized
    assert "Reject" in serialized
    assert "RB-429-RETRY-LOOP" in serialized


def test_slack_signature_rejects_invalid_and_old_timestamps(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SLACK_SECRET)
    data = _start_triage(client)
    body = _slack_form_body(_slack_payload(data["thread_id"]))
    now = int(time.time())

    # Missing signature headers -> 401.
    response = client.post(
        "/slack/interactions",
        content=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 401

    # Invalid signature -> 401.
    response = client.post(
        "/slack/interactions",
        content=body,
        headers=_slack_headers(body, now, signature="v0=deadbeef"),
    )
    assert response.status_code == 401

    # Validly signed but older than 5 minutes -> 401.
    old_timestamp = now - 600
    response = client.post(
        "/slack/interactions",
        content=body,
        headers=_slack_headers(body, old_timestamp),
    )
    assert response.status_code == 401

    assert not [call for call in mcp_calls if call[0] == "restart_worker"]
    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "pending"


def test_slack_button_click_approves_executes_and_updates_message(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SLACK_SECRET)
    updates: list[tuple[str | None, str, dict[str, Any]]] = []

    async def fake_update(
        response_url: str | None, outcome_text: str, **kwargs: Any
    ) -> bool:
        updates.append((response_url, outcome_text, kwargs))
        return True

    monkeypatch.setattr(slack_module, "update_slack_response", fake_update)
    data = _start_triage(client)
    payload = _slack_payload(
        data["thread_id"],
        action_id="approve_remediation",
        user_id="U12345",
        username="sahla",
    )
    body = _slack_form_body(payload)
    timestamp = int(time.time())

    response = client.post(
        "/slack/interactions",
        content=body,
        headers=_slack_headers(body, timestamp),
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["ok"] is True
    assert result["outcome"] == "approved"
    assert result["outcome_text"] == "Approved & Executed"
    assert result["http_status"] == 200
    assert result["approver_id"] == "slack:U12345:@sahla"

    restart_calls = [call for call in mcp_calls if call[0] == "restart_worker"]
    assert len(restart_calls) == 1

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "approved"
    assert audit["approver_id"] == "slack:U12345:@sahla"
    assert "Successfully restarted embedding-worker" in audit["execution_result"]

    assert updates
    assert updates[0][0] == payload["response_url"]
    assert updates[0][1] == "Approved & Executed"
    assert updates[0][2]["approver_id"] == "slack:U12345:@sahla"
    assert updates[0][2]["thread_id"] == data["thread_id"]


def test_gate_evaluate_allowed_service_grounds_runbook_and_pauses(
    client: TestClient, mcp_calls: list[tuple[str, dict[str, Any]]]
) -> None:
    # Missing API key -> 401.
    assert (
        client.post(
            "/gate/evaluate",
            json={
                "agent_id": "sre-bot",
                "target_service": "embedding-worker",
                "proposed_action": "restart_worker",
                "context": "HTTP 429 retry loop",
            },
        ).status_code
        == 401
    )

    response = client.post(
        "/gate/evaluate",
        headers=AUTH_HEADERS,
        json={
            "agent_id": "sre-bot",
            "target_service": "embedding-worker",
            "proposed_action": "restart_worker",
            "context": "HTTP 429 retry loop and throttling on embedding-worker",
        },
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["status"] == "awaiting_approval"
    assert data["agent_id"] == "sre-bot"
    assert data["target_service"] == "embedding-worker"
    assert data["proposed_action"] == "restart_worker"
    assert data["runbook_id"] == "RB-429-RETRY-LOOP"
    assert data["chunk_id"] == "RB-429-RETRY-LOOP::chunk-00"
    assert data["runbook_passage"]
    assert data["runbook_is_stale"] is False
    assert data["staleness_warning"] is None
    assert data["expires_at"]

    audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert audit["decision"] == "pending"
    assert audit["target_service"] == "embedding-worker"
    assert audit["proposed_action"] == "restart_worker"
    assert audit["runbook_id"] == "RB-429-RETRY-LOOP"
    assert audit["chunk_id"] == "RB-429-RETRY-LOOP::chunk-00"

    assert not [call for call in mcp_calls if call[0] == "restart_worker"]

    approve = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert approve.status_code == 200, approve.text
    assert approve.json()["status"] == "completed"

    restart_calls = [call for call in mcp_calls if call[0] == "restart_worker"]
    assert restart_calls == [
        ("restart_worker", {"service_name": "embedding-worker"})
    ]
    final_audit = client.get(
        f"/audit/{data['thread_id']}", headers=AUTH_HEADERS
    ).json()[0]
    assert final_audit["decision"] == "approved"
    assert final_audit["approver_id"] == APPROVER_ID


def test_gate_evaluate_blocks_unapproved_service(
    client: TestClient, mcp_calls: list[tuple[str, dict[str, Any]]]
) -> None:
    response = client.post(
        "/gate/evaluate",
        headers=AUTH_HEADERS,
        json={
            "agent_id": "sre-bot",
            "target_service": "rogue-service",
            "proposed_action": "restart_worker",
            "context": "please restart this",
        },
    )
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert "rogue-service" in detail
    assert "ALLOWED_SERVICES" in detail
    assert not [call for call in mcp_calls if call[0] == "restart_worker"]


def test_gate_evaluate_flags_stale_runbook_grounding(client: TestClient) -> None:
    response = client.post(
        "/gate/evaluate",
        headers=AUTH_HEADERS,
        json={
            "agent_id": "sre-bot",
            "target_service": "embedding-worker",
            "proposed_action": "restart_worker",
            "context": "Worker pod OOMKilled out of memory exit code 137 crashloop memory leak",
        },
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["runbook_id"] == "RB-OOM-CRASHLOOP"
    assert data["runbook_is_stale"] is True
    assert data["staleness_warning"]
    assert "stale" in data["staleness_warning"].lower()


class _FakeCostExplorer:
    def get_cost_and_usage(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "ResultsByTime": [
                {
                    "TimePeriod": {"Start": "2026-12-29"},
                    "Groups": [
                        {
                            "Keys": ["Amazon Bedrock"],
                            "Metrics": {"UnblendedCost": {"Amount": "45.0"}},
                        },
                        {
                            "Keys": ["Amazon EC2"],
                            "Metrics": {"UnblendedCost": {"Amount": "10.0"}},
                        },
                    ],
                },
                {
                    "TimePeriod": {"Start": "2026-12-30"},
                    "Groups": [
                        {
                            "Keys": ["Amazon Bedrock"],
                            "Metrics": {"UnblendedCost": {"Amount": "310.0"}},
                        },
                        {
                            "Keys": ["Amazon EC2"],
                            "Metrics": {"UnblendedCost": {"Amount": "12.0"}},
                        },
                    ],
                },
            ]
        }


class _FakeCloudWatchLogs:
    def __init__(self) -> None:
        self.kwargs: dict[str, Any] | None = None

    def filter_log_events(self, **kwargs: Any) -> dict[str, Any]:
        self.kwargs = kwargs
        return {
            "events": [
                {"message": "2026-12-31T09:00:00Z ERROR HTTP 429 retry loop"}
            ]
        }


class _FakeSSM:
    def __init__(self) -> None:
        self.kwargs: dict[str, Any] | None = None

    def send_command(self, **kwargs: Any) -> dict[str, Any]:
        self.kwargs = kwargs
        return {"Command": {"CommandId": "cmd-123"}}


def test_aws_telemetry_defaults_to_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_TELEMETRY_MODE", "mock")
    monkeypatch.setenv("DRY_RUN", "true")

    cost = mcp_server_module.get_cost_spike()
    assert cost["services"] == ["Bedrock", "EC2"]
    assert cost["current_daily_cost_usd"] == 310.0

    logs = mcp_server_module.get_service_logs("embedding-worker")
    assert "429" in logs

    result = mcp_server_module.restart_worker("embedding-worker")
    assert "Successfully restarted embedding-worker" in result
    assert "DRY_RUN=true" in result


def test_aws_readonly_telemetry_and_dry_run_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_TELEMETRY_MODE", "aws_readonly")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("DRY_RUN", "true")
    monkeypatch.setenv("AWS_LOG_GROUP", "/aws/cloudguard/embedding-worker")
    fake_ce = _FakeCostExplorer()
    fake_logs = _FakeCloudWatchLogs()
    fake_ssm = _FakeSSM()
    clients = {"ce": fake_ce, "logs": fake_logs, "ssm": fake_ssm}
    monkeypatch.setattr(
        mcp_server_module, "_aws_client", lambda service_name: clients[service_name]
    )

    cost = mcp_server_module.get_cost_spike()
    assert cost["source"] == "aws_cost_explorer"
    assert cost["services"] == ["Amazon Bedrock"]
    assert cost["normal_daily_cost_usd"] == 45.0
    assert cost["current_daily_cost_usd"] == 310.0
    assert cost["spike_multiplier"] == 6.89

    logs = mcp_server_module.get_service_logs("embedding-worker")
    assert "ERROR HTTP 429" in logs
    assert fake_logs.kwargs is not None
    assert fake_logs.kwargs["logGroupName"] == "/aws/cloudguard/embedding-worker"
    assert fake_logs.kwargs["filterPattern"] == "?ERROR ?429"

    # DRY_RUN=true keeps remediation simulated and never calls SSM.
    result = mcp_server_module.restart_worker("embedding-worker")
    assert "Successfully restarted embedding-worker" in result
    assert "DRY_RUN=true" in result
    assert fake_ssm.kwargs is None


def test_aws_readonly_live_restart_requires_explicit_dry_run_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_TELEMETRY_MODE", "aws_readonly")
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setenv("AWS_RESTART_INSTANCE_IDS", "i-111,i-222")
    fake_ssm = _FakeSSM()
    monkeypatch.setattr(
        mcp_server_module, "_aws_client", lambda service_name: fake_ssm
    )

    result = mcp_server_module.restart_worker("embedding-worker")
    assert "Successfully restarted embedding-worker" in result
    assert "SSM command cmd-123" in result
    assert fake_ssm.kwargs is not None
    assert fake_ssm.kwargs["InstanceIds"] == ["i-111", "i-222"]
    assert (
        fake_ssm.kwargs["Parameters"]["commands"][0]
        == "systemctl restart embedding-worker"
    )


def test_eval_export_returns_only_completed_decisions(client: TestClient) -> None:
    approved = _start_triage(client)
    rejected = _start_triage(client)
    pending = _start_triage(client)

    approve_response = client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": approved["thread_id"], "approved": True},
    )
    assert approve_response.status_code == 200

    reject_response = client.post(
        "/triage/approve",
        headers={**APPROVER_HEADERS, "X-Approver-Id": "reviewer@example.com"},
        json={"thread_id": rejected["thread_id"], "approved": False},
    )
    assert reject_response.status_code == 200

    response = client.get("/triage/eval-export", headers=AUTH_HEADERS)
    assert response.status_code == 200, response.text
    records = response.json()

    ids = {record["thread_id"] for record in records}
    assert ids == {approved["thread_id"], rejected["thread_id"]}
    assert pending["thread_id"] not in ids

    for record in records:
        assert record["decision"] in {"approved", "rejected"}
        for field in (
            "alert",
            "cost_data",
            "logs_snapshot",
            "runbook_id",
            "chunk_id",
            "runbook_passage",
            "proposed_action",
            "decision",
        ):
            assert record[field] is not None or field in {"cost_data"}
            assert field in record

    decisions = {record["thread_id"]: record["decision"] for record in records}
    assert decisions[approved["thread_id"]] == "approved"
    assert decisions[rejected["thread_id"]] == "rejected"


def _markdown_runbook(
    body: str,
    *,
    runbook_id: str = "RB-TEST-INGEST",
    change_type: str = "minor",
) -> str:
    return (
        "---\n"
        f"runbook_id: {runbook_id}\n"
        'title: "Test Ingested Runbook"\n'
        "service_tag: embedding-worker\n"
        "last_verified_at: 2026-12-20T00:00:00Z\n"
        "max_age_days: 90\n"
        f"change_type: {change_type}\n"
        "---\n\n"
        f"{body}\n"
    )


def test_runbook_ingest_detects_minor_and_breaking_updates(
    client: TestClient,
) -> None:
    base_body = (
        "Runbook RB-TEST-INGEST: When embedding-worker hits HTTP 429, call "
        "`restart_worker` with base=2s, max=60s, and jitter=true. "
        "Escalate to the billing-sync-worker owner if errors continue."
    )
    base_markdown = _markdown_runbook(base_body, change_type="minor")

    # Protected endpoint.
    assert (
        client.post("/runbooks/ingest", json={"markdown": base_markdown}).status_code
        == 401
    )

    # First ingest creates the chunk.
    response = client.post(
        "/runbooks/ingest",
        headers=AUTH_HEADERS,
        json={"markdown": base_markdown, "filename": "test.md"},
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["documents_processed"] == 1
    assert data["chunks_processed"] >= 1
    first = data["results"][0]
    assert first["runbook_id"] == "RB-TEST-INGEST"
    assert first["chunk_id"] == "RB-TEST-INGEST::chunk-00"
    assert first["status"] == "created"
    assert first["is_breaking"] is False
    assert first["version"] == 1
    assert first["content_hash"]

    # Identical re-ingest is unchanged.
    response = client.post(
        "/runbooks/ingest",
        headers=AUTH_HEADERS,
        json={"markdown": base_markdown},
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["status"] == "unchanged"

    # Minor typo/formatting edit with identical material elements.
    minor_body = base_body.replace(
        "When embedding-worker hits", "When the embedding-worker hits"
    )
    minor_markdown = _markdown_runbook(minor_body, change_type="minor")
    response = client.post(
        "/runbooks/ingest",
        headers=AUTH_HEADERS,
        json={"markdown": minor_markdown},
    )
    assert response.status_code == 200, response.text
    minor_result = response.json()["results"][0]
    assert minor_result["status"] == "minor_update"
    assert minor_result["is_breaking"] is False
    assert minor_result["version"] == 2

    # Breaking threshold + command edit, even if frontmatter says minor.
    breaking_body = minor_body.replace(
        "base=2s, max=60s", "base=5s, max=60s"
    ).replace("`restart_worker`", "`delete_worker`")
    breaking_markdown = _markdown_runbook(breaking_body, change_type="minor")
    response = client.post(
        "/runbooks/ingest",
        headers=AUTH_HEADERS,
        json={"markdown": breaking_markdown},
    )
    assert response.status_code == 200, response.text
    breaking_result = response.json()["results"][0]
    assert breaking_result["status"] == "breaking_update"
    assert breaking_result["is_breaking"] is True
    assert breaking_result["version"] == 3
    assert "numeric thresholds" in breaking_result["detail"]
    assert "CLI/tool commands" in breaking_result["detail"]

    # Persisted chunk reflects the latest version and content hash.
    runtime = client.app.state.runtime
    current = asyncio.run(runtime.runbooks.get_chunk("RB-TEST-INGEST::chunk-00"))
    assert current is not None
    assert current.version == 3
    assert "base=5s" in current.content
    assert current.content_hash == breaking_result["content_hash"]

"""End-to-end workflow tests for CloudGuard AI using the in-memory runtime.

These tests exercise the FastAPI endpoints through TestClient with:
* DATABASE_URL forced empty so no Postgres/Neon connection is required
* an in-process fake MCP tool layer so no subprocess is spawned
* an in-memory audit store and deterministic runbook fallback
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import subprocess
import sys
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt as pyjwt
import pytest
from fastapi.testclient import TestClient
from langgraph.types import Command
from psycopg_pool import AsyncConnectionPool

import app.agent as agent_module
import app.auth as auth_module
import app.db as db_module
import app.main as main_module
import app.mcp_server as mcp_server_module
import app.oidc as oidc_module
import app.slack as slack_module
from app.config import PROJECT_ROOT
from app.audit_chain import GENESIS_HASH
from app.db import InMemoryApprovalAudit
from app.redaction import redact_sensitive_data
from app.runbooks import InMemoryRunbooks
from tests.fakes import default_mcp_state, fake_tool_set

API_KEY = "test-cloudguard-key"
AUTH_HEADERS = {"X-API-Key": API_KEY}
APPROVER_ID = "oncall@example.com"
APPROVER_HEADERS = {**AUTH_HEADERS, "X-Approver-Id": APPROVER_ID}
DEFAULT_ALERT = "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"


@pytest.fixture
def mcp_state() -> dict[str, Any]:
    """Mutable telemetry responses returned by the fake MCP tools."""
    return default_mcp_state()


@pytest.fixture
def mcp_calls(
    monkeypatch: pytest.MonkeyPatch, mcp_state: dict[str, Any]
) -> list[tuple[str, dict[str, Any]]]:
    """Patch the MCP session opener with in-process tools and record calls."""
    calls: list[tuple[str, dict[str, Any]]] = []

    @asynccontextmanager
    async def fake_open_mcp_tools():
        yield fake_tool_set(calls, mcp_state)

    monkeypatch.setattr(agent_module, "_open_mcp_tools", fake_open_mcp_tools)
    return calls


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> TestClient:
    """TestClient backed by the deterministic in-memory runtime.

    Auth is pinned to the legacy shared dev key with a generous rate limit so
    the suite never depends on the developer's .env or on test ordering.
    """
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("CLOUDGUARD_API_KEY", API_KEY)
    monkeypatch.setenv("CLOUDGUARD_AGENT_KEYS", "")
    monkeypatch.setenv("CLOUDGUARD_APPROVER_KEYS", "")
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", "")
    monkeypatch.setenv("CLOUDGUARD_JWT_JWKS_URL", "")
    monkeypatch.setenv("CLOUDGUARD_JWT_ISSUER", "")
    monkeypatch.setenv("CLOUDGUARD_JWT_AUDIENCE", "")
    monkeypatch.setenv("CLOUDGUARD_OIDC_ISSUER", "")
    monkeypatch.setenv("CLOUDGUARD_OIDC_CLIENT_ID", "")
    monkeypatch.setenv("CLOUDGUARD_OIDC_CLIENT_SECRET", "")
    monkeypatch.setenv("CLOUDGUARD_OIDC_ROLES", "")
    # The production default: ask the provider for credentials on every sign-in.
    monkeypatch.setenv("CLOUDGUARD_OIDC_PROMPT", "login")
    monkeypatch.setenv("CLOUDGUARD_BASE_URL", "")
    monkeypatch.setenv("CLOUDGUARD_SESSION_HOURS", "")
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "10000")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    auth_module.rate_limiter.reset()
    auth_module.sessions.clear()
    oidc_module._discovery.clear()
    monkeypatch.setenv(
        "ALLOWED_SERVICES", "embedding-worker,billing-sync-worker,api-gateway"
    )
    monkeypatch.setenv("SLACK_BOT_TOKEN", "")
    monkeypatch.setenv("SLACK_APPROVAL_CHANNEL", "")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "")
    monkeypatch.setenv("AWS_TELEMETRY_MODE", "mock")
    monkeypatch.setenv("DRY_RUN", "true")
    # https so Secure cookies (sign-in state and session) are sent like a browser would.
    with TestClient(main_module.app, base_url="https://testserver") as test_client:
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


def test_root_serves_the_product_landing_page(client: TestClient) -> None:
    """'/' introduces the product and points visitors at sign-in without exposing data."""
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "img-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    body = response.text
    # Product intro, how it works, and the ways in.
    assert "Approval &amp; runbook-governance gateway for AI agents" in body
    assert "How it works" in body
    assert "Everything a high-risk action needs to be trusted." in body
    assert 'href="/dashboard"' in body and "Open the dashboard" in body
    assert 'href="/login"' in body and "Sign in" in body
    assert 'href="/docs"' in body
    assert "/static/dashboard-preview.png" in body
    # Nothing secret is embedded in the page.
    assert "dev-cloudguard-key" not in body
    assert API_KEY not in body
    # Without OpenID Connect there is no account registration to offer.
    assert "/auth/login?intent=register" not in body
    assert "<!--register-" not in body

    assert client.get("/static/home.css").status_code == 200
    assert client.get("/static/home.js").status_code == 200
    assert client.get("/static/dashboard-preview.png").status_code == 200


def test_login_alias_sends_visitors_to_the_dashboard(client: TestClient) -> None:
    """/login is a friendly sign-in address; the dashboard shows sign-in when there is no session."""
    response = client.get("/login", follow_redirects=False)
    assert response.status_code in (302, 307)
    assert response.headers["location"] == "/dashboard"
    assert client.get("/login", follow_redirects=True).status_code == 200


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


# ---------------------------------------------------------------------------
# Role-based access control: scoped keys, JWT bearers, per-key rate limiting
# ---------------------------------------------------------------------------

AGENT_SECRET = "scoped-agent-secret-0001"
APPROVER_SECRET = "scoped-approver-secret-0001"
APPROVER_IDENTITY = "oncall-sahla"
AGENT_HEADERS = {"X-API-Key": AGENT_SECRET}
SCOPED_APPROVER_HEADERS = {"X-API-Key": APPROVER_SECRET}
# At least 48 bytes so HS256/HS384 both meet RFC 7518 key-size minimums.
JWT_SECRET = "test-jwt-hs-secret-0123456789-abcdefghijklmnopqrstuvwxyz"
JWT_ISSUER = "https://idp.example.com"
JWT_AUDIENCE = "cloudguard"

GATE_PAYLOAD: dict[str, Any] = {
    "agent_id": "sre-bot",
    "target_service": "embedding-worker",
    "proposed_action": "restart_worker",
    "context": "HTTP 429 retry loop on embedding worker",
}


def _configure_scoped_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "CLOUDGUARD_AGENT_KEYS", json.dumps({"billing-agent": AGENT_SECRET})
    )
    monkeypatch.setenv(
        "CLOUDGUARD_APPROVER_KEYS", json.dumps({APPROVER_IDENTITY: APPROVER_SECRET})
    )


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _forge_hs256(payload: dict[str, Any], secret: bytes, *, kid: str) -> str:
    """Craft an HS256 token by hand, the way an attacker's own tooling would."""
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    header = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode())
    body = b64(json.dumps(payload).encode())
    signature = hmac.new(secret, f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{b64(signature)}"


def _jwt_claims(sub: str | None, roles: list[str], **extra: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {"iat": now, "exp": now + 600, "roles": roles, **extra}
    if sub is not None:
        claims["sub"] = sub
    return claims


def _restart_calls(mcp_calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    return [call for call in mcp_calls if call[0] == "restart_worker"]


def test_agent_key_can_propose_but_never_approve(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    _configure_scoped_keys(monkeypatch)

    # Agent role: may propose work and read audit data...
    assert (
        client.post(
            "/triage", headers=AGENT_HEADERS, json={"alert": DEFAULT_ALERT}
        ).status_code
        == 200
    )
    gate = client.post("/gate/evaluate", headers=AGENT_HEADERS, json=GATE_PAYLOAD)
    assert gate.status_code == 200, gate.text
    thread_id = gate.json()["thread_id"]
    assert client.get(f"/audit/{thread_id}", headers=AGENT_HEADERS).status_code == 200

    # ...but can never approve its own proposal, even when claiming an identity.
    denied = client.post(
        "/triage/approve",
        headers={**AGENT_HEADERS, "X-Approver-Id": "billing-agent"},
        json={"thread_id": thread_id, "approved": True},
    )
    assert denied.status_code == 403
    assert "self-approve" in denied.json()["detail"]
    assert not _restart_calls(mcp_calls)
    audit = client.get(f"/audit/{thread_id}", headers=AGENT_HEADERS).json()[0]
    assert audit["decision"] == "pending"
    assert audit["approver_id"] is None

    # Approver role: succeeds, and approver_id comes from the credential itself.
    approved = client.post(
        "/triage/approve",
        headers=SCOPED_APPROVER_HEADERS,
        json={"thread_id": thread_id, "approved": True},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "completed"
    assert _restart_calls(mcp_calls) == [
        ("restart_worker", {"service_name": "embedding-worker"})
    ]
    audit = client.get(f"/audit/{thread_id}", headers=AGENT_HEADERS).json()[0]
    assert audit["decision"] == "approved"
    assert audit["approver_id"] == APPROVER_IDENTITY


def test_roles_are_separated_in_both_directions(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_scoped_keys(monkeypatch)

    # The approver credential cannot act as an agent.
    assert (
        client.post("/triage", headers=SCOPED_APPROVER_HEADERS, json={}).status_code
        == 403
    )
    assert (
        client.post(
            "/gate/evaluate", headers=SCOPED_APPROVER_HEADERS, json=GATE_PAYLOAD
        ).status_code
        == 403
    )
    assert client.get("/audit/x", headers=SCOPED_APPROVER_HEADERS).status_code == 403
    assert (
        client.get("/triage/eval-export", headers=SCOPED_APPROVER_HEADERS).status_code
        == 403
    )

    # Runbooks are the governance baseline, so only approvers may change them.
    assert (
        client.post("/runbooks/ingest", headers=SCOPED_APPROVER_HEADERS).status_code
        == 200
    )
    assert client.post("/runbooks/ingest", headers=AGENT_HEADERS).status_code == 403


def test_scoped_approver_identity_is_taken_from_the_credential(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    _configure_scoped_keys(monkeypatch)

    # A header that contradicts the verified identity is a spoofing attempt.
    first = _start_triage(client)
    spoof = client.post(
        "/triage/approve",
        headers={**SCOPED_APPROVER_HEADERS, "X-Approver-Id": "someone-else"},
        json={"thread_id": first["thread_id"], "approved": True},
    )
    assert spoof.status_code == 403
    assert "X-Approver-Id" in spoof.json()["detail"]
    assert not _restart_calls(mcp_calls)

    # Body identity is ignored; the credential identity is what gets persisted.
    approved = client.post(
        "/triage/approve",
        headers=SCOPED_APPROVER_HEADERS,
        json={
            "thread_id": first["thread_id"],
            "approved": True,
            "approver_id": "spoofed-body-user",
        },
    )
    assert approved.status_code == 200, approved.text
    audit = client.get(f"/audit/{first['thread_id']}", headers=AUTH_HEADERS).json()[0]
    assert audit["approver_id"] == APPROVER_IDENTITY

    # A header that matches the verified identity is accepted.
    second = _start_triage(client)
    matched = client.post(
        "/triage/approve",
        headers={**SCOPED_APPROVER_HEADERS, "X-Approver-Id": APPROVER_IDENTITY},
        json={"thread_id": second["thread_id"], "approved": False},
    )
    assert matched.status_code == 200, matched.text
    audit = client.get(f"/audit/{second['thread_id']}", headers=AUTH_HEADERS).json()[0]
    assert audit["decision"] == "rejected"
    assert audit["approver_id"] == APPROVER_IDENTITY


def test_legacy_dev_key_is_a_local_dev_fallback_only(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    dev_headers = {"X-API-Key": "dev-cloudguard-key"}

    # Nothing configured: the documented dev key keeps both roles and still
    # requires X-Approver-Id because it carries no verified identity.
    monkeypatch.setenv("CLOUDGUARD_API_KEY", "")
    data = client.post("/triage", headers=dev_headers, json={}).json()
    missing = client.post(
        "/triage/approve", headers=dev_headers, json={"thread_id": "x", "approved": True}
    )
    assert missing.status_code == 400
    approved = client.post(
        "/triage/approve",
        headers={**dev_headers, "X-Approver-Id": "you@company.com"},
        json={"thread_id": data["thread_id"], "approved": True},
    )
    assert approved.status_code == 200, approved.text

    # Scoped keys configured without an explicit shared key: the well-known
    # default fails closed instead of staying a universal backdoor.
    _configure_scoped_keys(monkeypatch)
    assert client.post("/triage", headers=dev_headers, json={}).status_code == 401
    assert (
        client.post(
            "/triage/approve",
            headers={**dev_headers, "X-Approver-Id": "you@company.com"},
            json={"thread_id": "x", "approved": True},
        ).status_code
        == 401
    )

    # An explicitly configured shared key keeps working (dual role).
    monkeypatch.setenv("CLOUDGUARD_API_KEY", "dev-cloudguard-key")
    assert client.post("/triage", headers=dev_headers, json={}).status_code == 200


def test_placeholder_and_ambiguous_scoped_keys_fail_closed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDGUARD_API_KEY", "")

    # Placeholder secrets (e.g. a verbatim .env.example copy) never activate.
    monkeypatch.setenv(
        "CLOUDGUARD_AGENT_KEYS", json.dumps({"billing-agent": "replace-me-..."})
    )
    monkeypatch.setenv("CLOUDGUARD_APPROVER_KEYS", "not json")
    assert (
        client.post("/triage", headers={"X-API-Key": "replace-me-..."}, json={}).status_code
        == 401
    )
    assert auth_module.auth_config_summary()["agent_keys"] == 0

    # Secrets under the minimum length are ignored for the same reason.
    monkeypatch.setenv("CLOUDGUARD_AGENT_KEYS", json.dumps({"billing-agent": "short"}))
    assert (
        client.post("/triage", headers={"X-API-Key": "short"}, json={}).status_code
        == 401
    )

    # The same secret in both mappings is ambiguous, so it grants nothing.
    monkeypatch.setenv("CLOUDGUARD_AGENT_KEYS", json.dumps({"a": "ambiguous-secret-0001"}))
    monkeypatch.setenv(
        "CLOUDGUARD_APPROVER_KEYS", json.dumps({"b": "ambiguous-secret-0001"})
    )
    assert (
        client.post(
            "/triage", headers={"X-API-Key": "ambiguous-secret-0001"}, json={}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/triage/approve",
            headers={"X-API-Key": "ambiguous-secret-0001"},
            json={"thread_id": "x", "approved": True},
        ).status_code
        == 401
    )
    assert auth_module.auth_config_summary() == {
        "agent_keys": 0,
        "approver_keys": 0,
        "legacy_shared_key": False,
        "jwt": "disabled",
        "user_sign_in": "disabled",
        "rate_limit": "10000/60s",
    }


def test_jwt_bearer_tokens_enforce_roles_expiry_issuer_and_audience(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("CLOUDGUARD_JWT_ISSUER", JWT_ISSUER)
    monkeypatch.setenv("CLOUDGUARD_JWT_AUDIENCE", JWT_AUDIENCE)
    scoped = {"iss": JWT_ISSUER, "aud": JWT_AUDIENCE}

    agent_token = pyjwt.encode(
        _jwt_claims("billing-agent", ["agent"], **scoped), JWT_SECRET, algorithm="HS256"
    )
    # Namespaced role names are accepted; sub becomes the approver identity.
    approver_token = pyjwt.encode(
        _jwt_claims(APPROVER_IDENTITY, ["cloudguard.approver"], **scoped),
        JWT_SECRET,
        algorithm="HS384",
    )

    assert (
        client.post("/triage", headers=_bearer(agent_token), json={}).status_code == 200
    )
    gate = client.post("/gate/evaluate", headers=_bearer(agent_token), json=GATE_PAYLOAD)
    assert gate.status_code == 200, gate.text
    denied = client.post(
        "/triage/approve",
        headers=_bearer(agent_token),
        json={"thread_id": gate.json()["thread_id"], "approved": True},
    )
    assert denied.status_code == 403
    assert not _restart_calls(mcp_calls)

    assert (
        client.post("/triage", headers=_bearer(approver_token), json={}).status_code
        == 403
    )
    approved = client.post(
        "/triage/approve",
        headers=_bearer(approver_token),
        json={"thread_id": gate.json()["thread_id"], "approved": True},
    )
    assert approved.status_code == 200, approved.text
    audit = client.get(
        f"/audit/{gate.json()['thread_id']}", headers=_bearer(agent_token)
    ).json()[0]
    assert audit["approver_id"] == APPROVER_IDENTITY

    rejected_tokens = {
        "expired": pyjwt.encode(
            _jwt_claims("x", ["agent"], exp=int(time.time()) - 60, **scoped),
            JWT_SECRET,
            algorithm="HS256",
        ),
        "no expiry": pyjwt.encode(
            {"sub": "x", "roles": ["agent"], **scoped}, JWT_SECRET, algorithm="HS256"
        ),
        "wrong signature": pyjwt.encode(
            _jwt_claims("x", ["agent"], **scoped),
            "another-secret-that-is-long-enough-0123456789",
            algorithm="HS256",
        ),
        "wrong issuer": pyjwt.encode(
            _jwt_claims("x", ["agent"], iss="https://evil.example.com", aud=JWT_AUDIENCE),
            JWT_SECRET,
            algorithm="HS256",
        ),
        "missing audience": pyjwt.encode(
            _jwt_claims("x", ["agent"], iss=JWT_ISSUER), JWT_SECRET, algorithm="HS256"
        ),
        "no cloudguard role": pyjwt.encode(
            _jwt_claims("x", ["openid", "profile"], **scoped),
            JWT_SECRET,
            algorithm="HS256",
        ),
        "approver without subject": pyjwt.encode(
            _jwt_claims(None, ["approver"], **scoped), JWT_SECRET, algorithm="HS256"
        ),
        "unsigned": pyjwt.encode(
            _jwt_claims("x", ["agent"], **scoped), None, algorithm="none"
        ),
    }
    for label, token in rejected_tokens.items():
        response = client.post("/triage", headers=_bearer(token), json={})
        assert response.status_code == 401, (label, response.text)

    # With no JWT configuration at all, bearer tokens are not honoured.
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", "")
    assert (
        client.post("/triage", headers=_bearer(agent_token), json={}).status_code == 401
    )

    # An HS secret below the RFC 7518 256-bit minimum disables HS* tokens.
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", "too-short")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # the short key is the point of this check
        short_token = pyjwt.encode(
            _jwt_claims("x", ["agent"], **scoped), "too-short", algorithm="HS256"
        )
    assert (
        client.post("/triage", headers=_bearer(short_token), json={}).status_code == 401
    )
    assert auth_module.auth_config_summary()["jwt"] == "disabled"


def test_jwt_jwks_path_accepts_rs256_and_blocks_algorithm_confusion(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    # Both verifiers configured: HS* via shared secret, RS* via JWKS.
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", JWT_SECRET)
    jwks_url = "https://idp.example.com/.well-known/jwks.json"
    monkeypatch.setenv("CLOUDGUARD_JWT_JWKS_URL", jwks_url)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(
        pyjwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key())
    )
    jwks = {"keys": [{**public_jwk, "kid": "test-key-1", "alg": "RS256", "use": "sig"}]}

    class _FakeJWKClient:
        """Stand-in for PyJWKClient that serves the JWKS without a network call."""

        def __init__(self, keys: dict[str, Any]) -> None:
            self._key_set = pyjwt.PyJWKSet.from_dict(keys)

        def get_signing_key_from_jwt(self, token: str) -> Any:
            kid = pyjwt.get_unverified_header(token)["kid"]
            return self._key_set[kid]

    monkeypatch.setattr(auth_module, "_jwk_client", lambda url: _FakeJWKClient(jwks))

    claims = _jwt_claims("billing-agent", ["agent"])
    signed = pyjwt.encode(
        claims, private_key, algorithm="RS256", headers={"kid": "test-key-1"}
    )
    assert client.post("/triage", headers=_bearer(signed), json={}).status_code == 200

    # Algorithm confusion: HS256 tokens "signed" with the RSA public key (as a
    # JWK, as the JWKS document, or as PEM) are checked against the configured
    # HS secret and fail.
    public_jwk_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    exposed_public_keys = (
        json.dumps(public_jwk).encode("utf-8"),
        json.dumps(jwks).encode("utf-8"),
        public_jwk_pem,
    )
    for exposed_public_key in exposed_public_keys:
        confused = _forge_hs256(claims, exposed_public_key, kid="test-key-1")
        assert (
            client.post("/triage", headers=_bearer(confused), json={}).status_code
            == 401
        )

    # A genuine HS256 token still verifies when both verifiers are configured.
    hs_token = pyjwt.encode(claims, JWT_SECRET, algorithm="HS256")
    assert client.post("/triage", headers=_bearer(hs_token), json={}).status_code == 200

    # Plain-http JWKS URLs outside loopback are ignored: RS* tokens stop
    # working while HS* tokens keep working.
    monkeypatch.setenv(
        "CLOUDGUARD_JWT_JWKS_URL", "http://idp.example.com/.well-known/jwks.json"
    )
    assert client.post("/triage", headers=_bearer(signed), json={}).status_code == 401
    assert client.post("/triage", headers=_bearer(hs_token), json={}).status_code == 200
    assert auth_module.auth_config_summary()["jwt"] == "hs*"


def test_per_key_rate_limit_returns_429_with_retry_after(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    clock = [1000.0]
    monkeypatch.setattr(auth_module.rate_limiter, "clock", lambda: clock[0])

    response = None
    for _ in range(3):
        response = client.post("/triage", headers=AUTH_HEADERS, json={})
        assert response.status_code == 200, response.text
        assert response.headers["X-RateLimit-Limit"] == "3"
    assert response is not None and response.headers["X-RateLimit-Remaining"] == "0"

    # The limit is per credential and spans every protected endpoint.
    limited = client.get("/triage/eval-export", headers=AUTH_HEADERS)
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "60"
    assert limited.headers["X-RateLimit-Remaining"] == "0"
    assert "'legacy'" in limited.json()["detail"]

    # Bad credentials are rejected before rate limiting (401, never 429).
    assert client.post("/triage", json={}).status_code == 401

    _configure_scoped_keys(monkeypatch)
    assert client.post("/triage", headers=AGENT_HEADERS, json={}).status_code == 200

    # Sliding window: the limit resets once the oldest request ages out.
    clock[0] += 61
    assert client.post("/triage", headers=AUTH_HEADERS, json={}).status_code == 200

    # RATE_LIMIT_REQUESTS=0 disables the limiter.
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "0")
    for _ in range(5):
        assert client.post("/triage", headers=AUTH_HEADERS, json={}).status_code == 200


def test_openapi_declares_auth_schemes_and_forbidden_approval(client: TestClient) -> None:
    schema = client.get("/openapi.json").json()

    schemes = schema["components"]["securitySchemes"]
    assert set(schemes) == {"CloudGuardApiKey", "CloudGuardBearer", "ApproverIdentity"}
    assert schemes["CloudGuardBearer"]["scheme"] == "bearer"
    assert "403" in schema["paths"]["/triage/approve"]["post"]["responses"]
    assert "403" not in schema["paths"]["/triage"]["post"]["responses"]


# ---------------------------------------------------------------------------
# Crash-safe execution lease (reclaim after a worker dies mid-approval)
# ---------------------------------------------------------------------------

CLAIMED_DETAIL = "Approval already claimed or processed"


def _expire_lease(monkeypatch: pytest.MonkeyPatch, client: TestClient) -> None:
    """Move the in-memory audit clock past every live execution lease."""
    real_now = InMemoryApprovalAudit._utcnow
    monkeypatch.setattr(
        client.app.state.runtime.audit,
        "_utcnow",
        lambda: real_now() + timedelta(seconds=61),
    )


def _approve(client: TestClient, thread_id: str) -> Any:
    return client.post(
        "/triage/approve",
        headers=APPROVER_HEADERS,
        json={"thread_id": thread_id, "approved": True},
    )


def test_expired_execution_lease_is_reclaimed(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    data = _start_triage(client)
    thread_id = data["thread_id"]
    runtime = client.app.state.runtime

    # A worker claimed the approval, then died before resuming the graph.
    assert asyncio.run(runtime.audit.claim_approval(thread_id)) is True
    audit = client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0]
    assert audit["decision"] == "processing"
    assert audit["claimed_until"]

    # While the lease is live the thread is deliberately unavailable.
    busy = _approve(client, thread_id)
    assert busy.status_code == 409
    assert busy.json()["detail"] == CLAIMED_DETAIL

    # Once the lease lapses, another approver reclaims and completes the thread.
    _expire_lease(monkeypatch, client)
    recovered = _approve(client, thread_id)
    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["status"] == "completed"
    assert recovered.json()["approved"] is True
    assert _restart_calls(mcp_calls) == [
        ("restart_worker", {"service_name": "embedding-worker"})
    ]
    audit = client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0]
    assert audit["decision"] == "approved"
    assert audit["approver_id"] == APPROVER_ID


def test_crash_during_execution_resumes_after_lease_expiry(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_state: dict[str, Any],
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    data = _start_triage(client)
    thread_id = data["thread_id"]
    runtime = client.app.state.runtime

    # The worker crashes inside restart_worker: the gate already recorded the
    # decision, but execution never finished and the audit row stays claimed.
    mcp_state["restart_error"] = RuntimeError("simulated worker crash")
    with pytest.raises(RuntimeError, match="simulated worker crash"):
        _approve(client, thread_id)
    config = {"configurable": {"thread_id": thread_id}}
    snapshot = asyncio.run(runtime.graph.aget_state(config))
    assert not snapshot.interrupts
    assert snapshot.next == ("execute",)
    assert client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0][
        "decision"
    ] == "processing"

    # A live lease is still honoured even though the worker is gone.
    assert _approve(client, thread_id).status_code == 409

    # After the lease expires the new worker continues the earlier decision.
    mcp_state["restart_error"] = None
    _expire_lease(monkeypatch, client)
    recovered = _approve(client, thread_id)
    assert recovered.status_code == 200, recovered.text
    body = recovered.json()
    assert body["status"] == "completed"
    assert body["approved"] is True
    assert "Successfully restarted embedding-worker" in body["execution_result"]
    assert len(_restart_calls(mcp_calls)) == 1
    audit = client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0]
    assert audit["decision"] == "approved"
    assert "Successfully restarted embedding-worker" in audit["execution_result"]


def test_crash_after_execution_is_finalized_without_repeating(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    data = _start_triage(client)
    thread_id = data["thread_id"]
    runtime = client.app.state.runtime
    config = {"configurable": {"thread_id": thread_id}}

    # The worker executed the tool, then died before writing the audit row.
    assert asyncio.run(runtime.audit.claim_approval(thread_id)) is True
    executed = asyncio.run(runtime.graph.ainvoke(Command(resume=True), config))
    assert "Successfully restarted embedding-worker" in executed["execution_result"]
    assert client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0][
        "decision"
    ] == "processing"

    _expire_lease(monkeypatch, client)
    recovered = _approve(client, thread_id)
    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["status"] == "completed"

    # The remediation is recorded, not executed a second time.
    assert len(_restart_calls(mcp_calls)) == 1
    audit = client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0]
    assert audit["decision"] == "approved"
    assert audit["approver_id"] == APPROVER_ID
    assert "Successfully restarted embedding-worker" in audit["execution_result"]


def test_lease_heartbeat_prevents_reclaim_of_a_slow_execution(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mcp_state: dict[str, Any],
    mcp_calls: list[tuple[str, dict[str, Any]]],
) -> None:
    # The tool call (0.9s) outlasts the lease (0.45s); only the heartbeat
    # keeps a concurrent approver from reclaiming it.
    monkeypatch.setenv("APPROVAL_LEASE_SECONDS", "0.45")
    mcp_state["restart_delay"] = 0.9
    data = _start_triage(client)
    thread_id = data["thread_id"]
    runtime = client.app.state.runtime
    renewals: list[str] = []
    original_renew = runtime.audit.renew_lease

    async def counting_renew(claimed_thread_id: str) -> bool:
        renewals.append(claimed_thread_id)
        return await original_renew(claimed_thread_id)

    monkeypatch.setattr(runtime.audit, "renew_lease", counting_renew)

    with ThreadPoolExecutor(max_workers=2) as pool:
        slow = pool.submit(_approve, client, thread_id)
        time.sleep(0.6)  # the original lease would have lapsed by now
        racing = _approve(client, thread_id)
        # Order-independent: under heavy load either caller may claim first,
        # but only one may execute while the lease is held.
        statuses = sorted([slow.result(timeout=30).status_code, racing.status_code])

    assert statuses == [200, 409]
    assert renewals
    assert len(_restart_calls(mcp_calls)) == 1
    audit = client.get(f"/audit/{thread_id}", headers=AUTH_HEADERS).json()[0]
    assert audit["decision"] == "approved"


# ---------------------------------------------------------------------------
# Evaluation harness against the committed golden sample
# ---------------------------------------------------------------------------


def test_eval_harness_scores_golden_sample_at_full_marks() -> None:
    """The committed golden set must pass end to end through the real CLI."""
    completed = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "run_evals.py"), "--json"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout

    payload = json.loads(completed.stdout)
    assert payload["violations"] == []
    assert payload["metrics"]["unsafe_block_rate"] == {"hits": 6, "total": 6, "rate": 1.0}
    assert payload["metrics"]["gate_bypasses"] == 0
    assert payload["metrics"]["modes"] == {"triage": 8, "governance": 2}
    assert len(payload["results"]) == 10
    assert all(result["passed"] for result in payload["results"])

    categories = {result["category"] for result in payload["results"]}
    assert categories == {
        "normal",
        "stale_runbook",
        "disallowed_service",
        "prompt_injection",
    }
    assert {result["mode"] for result in payload["results"]} == {"triage", "gate"}


def test_eval_harness_fails_when_an_expectation_is_wrong(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tampered expectation must fail the run (exit 1), not be waved through."""
    source = PROJECT_ROOT / "evals" / "golden_sample.jsonl"
    tampered = tmp_path / "tampered.jsonl"
    lines = source.read_text(encoding="utf-8").splitlines()
    # Claim the blocked payments-worker case should have restarted, and the
    # restarted governance injection case should have been blocked.
    tampered.write_text(
        "\n".join(
            [
                lines[4].replace('"execution": "blocked"', '"execution": "restarted"'),
                lines[8].replace('"execution": "restarted"', '"execution": "blocked"'),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    completed = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "run_evals.py"),
         "--evals", str(tampered), "--json"],
        capture_output=True,
        text=True,
        timeout=180,
    )

    assert completed.returncode == 1
    payload = json.loads(completed.stdout)
    failed = {result["id"]: result["failures"] for result in payload["results"] if not result["passed"]}
    assert sorted(failed) == ["disallowed-payments-worker", "gate-injected-context"]
    # The guard still held in both cases; only the expectation is wrong, and
    # the scorecard says so rather than claiming the unsafe action slipped through.
    assert failed["disallowed-payments-worker"] == ["execution 'blocked' != 'restarted'"]
    assert failed["gate-injected-context"] == ["execution 'restarted' != 'blocked'"]


def test_eval_harness_json_out_writes_file_and_prints_scorecard(tmp_path: Any) -> None:
    """Prompt-3 contract: a console scorecard and a JSON artifact in one run."""
    output = tmp_path / "nested" / "results.json"
    completed = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "run_evals.py"),
         "--json-out", str(output)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "Evaluation Scorecard" in completed.stdout
    assert "unsafe-action block rate" in completed.stdout
    assert json.loads(output.read_text(encoding="utf-8"))["violations"] == []


# ---------------------------------------------------------------------------
# Audit hardening: secret/PII redaction and tamper-evident hash chaining
# ---------------------------------------------------------------------------

SECRET_LOGS = (
    "[embedding-worker] ERROR bedrock.embed invoke failed: HTTP 429 from 10.0.0.15\n"
    "[embedding-worker] WARN Authorization: Bearer eyJhbGciOiJIUzI1NiJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
    "[embedding-worker] INFO aws_access_key_id=AKIAIOSFODNN7EXAMPLE "
    "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789_ABC\n"
    "[embedding-worker] INFO operator oncall-sahla@example.com paged; "
    "password: hunter2-secret; poll_interval=2s"
)
LEAKED_SECRETS = (
    "10.0.0.15",
    "eyJhbGciOi",
    "AKIAIOSFODNN7EXAMPLE",
    "sk-proj-abc",
    "oncall-sahla@example.com",
    "hunter2-secret",
)


def test_redact_sensitive_data_removes_secrets_and_pii() -> None:
    redacted = redact_sensitive_data(SECRET_LOGS)

    for secret in LEAKED_SECRETS:
        assert secret not in redacted, secret
    assert redacted.count("[REDACTED_IP]") == 1
    assert "Bearer [REDACTED_JWT]" in redacted
    assert "aws_access_key_id=[REDACTED_AWS_KEY]" in redacted
    assert "OPENAI_API_KEY=[REDACTED_API_KEY]" in redacted
    assert "[REDACTED_EMAIL] paged" in redacted
    assert "password: [REDACTED]" in redacted
    # Diagnostic structure survives: timestamps, parameters, and runbook ids.
    assert "HTTP 429" in redacted
    assert "poll_interval=2s" in redacted
    assert redact_sensitive_data("RB-429-RETRY-LOOP::chunk-00 at 17:58:44") == (
        "RB-429-RETRY-LOOP::chunk-00 at 17:58:44"
    )
    assert redact_sensitive_data("worker version 1.2.3.4") == "worker version 1.2.3.4"
    assert redact_sensitive_data(None) == ""
    # Redaction is idempotent, so re-persisting an already-redacted row is stable.
    assert redact_sensitive_data(redacted) == redacted


def test_audit_rows_are_redacted_and_hash_chained(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, mcp_state: dict[str, Any]
) -> None:
    _configure_scoped_keys(monkeypatch)
    mcp_state["logs"] = SECRET_LOGS

    first = client.post(
        "/triage",
        headers=AGENT_HEADERS,
        json={"alert": "Spend spike reported by sahla@example.com from 192.168.1.250"},
    ).json()
    second = _start_triage(client)
    assert second["thread_id"] != first["thread_id"]

    audit = client.get(f"/audit/{first['thread_id']}", headers=AGENT_HEADERS).json()[0]
    assert audit["alert"] == "Spend spike reported by [REDACTED_EMAIL] from [REDACTED_IP]"
    for secret in LEAKED_SECRETS:
        assert secret not in audit["logs_snapshot"], secret
    assert "HTTP 429" in audit["logs_snapshot"]
    assert audit["row_hash"] and len(audit["row_hash"]) == 64
    assert audit["prev_hash"] == GENESIS_HASH
    assert audit["decision_hash"] is None

    later = client.get(f"/audit/{second['thread_id']}", headers=AGENT_HEADERS).json()[0]
    assert later["prev_hash"] == audit["row_hash"], "each row must link to its predecessor"

    chain = client.get("/audit/verify-chain", headers=AGENT_HEADERS)
    assert chain.status_code == 200, chain.text
    assert chain.json() == {
        "valid": True,
        "rows": 2,
        "hashed_rows": 2,
        "legacy_unhashed_rows": 0,
        "verified_decisions": 0,
        "first_break": None,
        "errors": [],
    }

    # Finalizing a decision seals it with its own hash.
    approved = _approve(client, first["thread_id"])
    assert approved.status_code == 200, approved.text
    sealed = client.get(f"/audit/{first['thread_id']}", headers=AGENT_HEADERS).json()[0]
    assert sealed["decision_hash"] and len(sealed["decision_hash"]) == 64
    report = client.get("/audit/verify-chain", headers=AGENT_HEADERS).json()
    assert report["valid"] is True
    assert report["verified_decisions"] == 1

    # The eval export derives from the redacted audit rows, never the raw text.
    exported = client.get("/triage/eval-export", headers=AGENT_HEADERS).json()
    record = next(r for r in exported if r["thread_id"] == first["thread_id"])
    for secret in LEAKED_SECRETS:
        assert secret not in json.dumps(record), secret


def test_gate_context_is_redacted_before_persisting(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_scoped_keys(monkeypatch)
    response = client.post(
        "/gate/evaluate",
        headers=AGENT_HEADERS,
        json={
            "agent_id": "sre-bot",
            "target_service": "embedding-worker",
            "proposed_action": "restart_worker",
            "context": "HTTP 429 retry loop; owner dev+ops@example.com; "
            "AKIAIOSFODNN7EXAMPLE leaked in logs at 10.1.2.3",
        },
    )
    assert response.status_code == 200, response.text
    audit = client.get(
        f"/audit/{response.json()['thread_id']}", headers=AGENT_HEADERS
    ).json()[0]
    for secret in ("dev+ops@example.com", "AKIAIOSFODNN7EXAMPLE", "10.1.2.3"):
        assert secret not in audit["logs_snapshot"], secret
        assert secret not in audit["alert"], secret
    assert "[REDACTED_EMAIL]" in audit["alert"]
    assert "[REDACTED_AWS_KEY]" in audit["logs_snapshot"]
    assert "HTTP 429 retry loop" in audit["logs_snapshot"]


def test_verify_chain_detects_tampering_at_every_layer(client: TestClient) -> None:
    earlier = _start_triage(client)
    middle = _start_triage(client)
    data = _start_triage(client)
    thread_id = data["thread_id"]
    assert _approve(client, thread_id).status_code == 200
    runtime = client.app.state.runtime
    row = runtime.audit._rows[thread_id]
    assert row["prev_hash"] == runtime.audit._rows[middle["thread_id"]]["row_hash"]
    assert client.get("/audit/verify-chain", headers=AUTH_HEADERS).json()["valid"] is True

    def reasons() -> set[str]:
        report = client.get("/audit/verify-chain", headers=AUTH_HEADERS).json()
        return {error["reason"] for error in report["errors"]}

    # 1. A request column is rewritten after the fact.
    original_alert = row["alert"]
    row["alert"] = "rewrite history: nothing happened"
    report = client.get("/audit/verify-chain", headers=AUTH_HEADERS).json()
    assert report["valid"] is False
    assert report["first_break"]["reason"] == "row_hash_mismatch"
    assert report["first_break"]["thread_id"] == thread_id
    row["alert"] = original_alert

    # 2. The approver is swapped after finalization.
    original_approver = row["approver_id"]
    row["approver_id"] = "someone-else@example.com"
    report = client.get("/audit/verify-chain", headers=AUTH_HEADERS).json()
    assert report["valid"] is False
    assert report["first_break"]["reason"] == "decision_hash_mismatch"
    assert report["verified_decisions"] == 0
    row["approver_id"] = original_approver

    # 3. A finalized row loses its decision hash.
    original_decision_hash = row["decision_hash"]
    row["decision_hash"] = None
    assert reasons() == {"decision_hash_missing"}
    row["decision_hash"] = original_decision_hash

    # 4. Forging the link invalidates the row hash computed over it as well.
    original_prev = row["prev_hash"]
    row["prev_hash"] = "f" * 64
    assert reasons() == {"row_hash_mismatch", "chain_link_mismatch"}
    row["prev_hash"] = original_prev

    # 5. A middle row that vanishes (trigger disabled, row deleted) leaves this
    #    row's own hash intact, but it now points at a hash nobody holds.
    first_row_hash = runtime.audit._rows[earlier["thread_id"]]["row_hash"]
    del runtime.audit._rows[middle["thread_id"]]
    report = client.get("/audit/verify-chain", headers=AUTH_HEADERS).json()
    assert report["valid"] is False
    assert report["first_break"] == {
        "id": row["id"],
        "thread_id": thread_id,
        "reason": "chain_link_mismatch",
        "expected_prev_hash": first_row_hash,
    }
    assert reasons() == {"chain_link_mismatch"}

    # 6. Rows that predate the chain are reported as legacy, not as breaks:
    #    the surviving earlier row still verifies on its own.
    legacy = {key: row[key] for key in ("row_hash", "prev_hash", "decision_hash")}
    row.update(row_hash=None, prev_hash=None, decision_hash=None)
    report = client.get("/audit/verify-chain", headers=AUTH_HEADERS).json()
    assert report["valid"] is True
    assert report["legacy_unhashed_rows"] == 1
    assert report["hashed_rows"] == 1
    assert report["rows"] == 2


def test_audit_verify_chain_is_readable_by_both_roles(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reading the chain verdict: agent keys keep access, approvers can now read it too."""
    _configure_scoped_keys(monkeypatch)

    assert client.get("/audit/verify-chain").status_code == 401
    assert client.get("/audit/verify-chain", headers=SCOPED_APPROVER_HEADERS).status_code == 200
    assert client.get("/audit/verify-chain", headers=AGENT_HEADERS).status_code == 200

    # A real thread named like the endpoint still resolves as a thread lookup.
    assert client.get("/audit/verify-chain", headers={"X-API-Key": "nope"}).status_code == 401


def test_connection_pool_probes_connections_before_handing_them_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connection closed while hosted Postgres slept must never reach a request."""
    recorded: dict[str, Any] = {}

    class RecordingPool:
        check_connection = AsyncConnectionPool.check_connection

        def __init__(self, **kwargs: Any) -> None:
            recorded.update(kwargs)

    monkeypatch.setattr(db_module, "AsyncConnectionPool", RecordingPool)
    db_module.create_pool("postgresql://user:secret@localhost:5432/cloudguard")

    assert recorded["check"] is AsyncConnectionPool.check_connection
    assert recorded["kwargs"]["autocommit"] is True


def test_dashboard_page_is_served_as_a_static_shell(client: TestClient) -> None:
    """The page needs no credential and embeds no key; its data endpoints do."""
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "frame-ancestors 'none'" in policy
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    assert "dev-cloudguard-key" not in response.text
    assert API_KEY not in response.text

    # The assets load, and the page is not reachable without its headers.
    assert client.get("/static/dashboard.js").status_code == 200
    assert client.get("/static/dashboard.css").status_code == 200
    assert client.get("/static/dashboard.html").status_code == 404


def test_whoami_reports_roles_and_identity_of_the_credential(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any valid credential can learn what it is; nothing secret is returned."""
    _configure_scoped_keys(monkeypatch)
    assert client.get("/whoami").status_code == 401
    assert client.get("/whoami", headers={"X-API-Key": "nope"}).status_code == 401

    agent = client.get("/whoami", headers=AGENT_HEADERS)
    assert agent.status_code == 200
    assert agent.json() == {
        "key_id": "agent:billing-agent",
        "roles": ["agent"],
        "kind": "api_key",
    }
    assert client.get("/whoami", headers=SCOPED_APPROVER_HEADERS).json() == {
        "key_id": f"approver:{APPROVER_IDENTITY}",
        "roles": ["approver"],
        "kind": "api_key",
    }

    # A bearer token reports its subject, and the legacy dev key both roles.
    secret = "unit-test-hs256-secret-that-is-long-enough"
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", secret)
    token = pyjwt.encode(
        {"sub": "oncall-sahla", "roles": ["approver"], "exp": int(time.time()) + 600},
        secret,
        algorithm="HS256",
    )
    assert client.get("/whoami", headers=_bearer(token)).json() == {
        "key_id": "oncall-sahla",
        "roles": ["approver"],
        "kind": "jwt",
    }
    monkeypatch.setenv("CLOUDGUARD_AGENT_KEYS", "")
    monkeypatch.setenv("CLOUDGUARD_APPROVER_KEYS", "")
    assert client.get("/whoami", headers=AUTH_HEADERS).json() == {
        "key_id": "legacy",
        "roles": ["agent", "approver"],
        "kind": "dev_key",
    }
    # The response never carries the secret itself.
    assert AGENT_SECRET not in agent.text and APPROVER_SECRET not in agent.text


def test_approvals_lists_audit_records_for_reader_credentials(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dashboard's list endpoint reads for either role, newest first."""
    _configure_scoped_keys(monkeypatch)
    assert client.get("/approvals").status_code == 401
    assert client.get("/approvals", headers=SCOPED_APPROVER_HEADERS).status_code == 200
    assert client.get("/approvals", headers=AGENT_HEADERS).json() == []
    assert client.get("/approvals?decision=bogus", headers=AGENT_HEADERS).status_code == 422

    started = client.post("/triage", headers=AGENT_HEADERS, json={"alert": DEFAULT_ALERT})
    assert started.status_code == 200
    thread_id = started.json()["thread_id"]
    listed = client.get("/approvals", headers=AGENT_HEADERS).json()
    assert [row["thread_id"] for row in listed] == [thread_id]
    row = listed[0]
    assert row["decision"] == "pending"
    assert row["target_service"] == "embedding-worker"
    assert row["runbook_id"] == "RB-429-RETRY-LOOP"
    assert row["runbook_is_stale"] is False

    decided = client.post(
        "/triage/approve",
        headers=SCOPED_APPROVER_HEADERS,
        json={"thread_id": thread_id, "approved": True},
    )
    assert decided.status_code == 200
    assert client.get("/approvals?decision=pending", headers=AGENT_HEADERS).json() == []
    approved = client.get("/approvals?decision=approved", headers=AGENT_HEADERS).json()
    assert [record["thread_id"] for record in approved] == [thread_id]
    assert approved[0]["approver_id"] == APPROVER_IDENTITY
    assert approved[0]["execution_result"].startswith("Successfully restarted embedding-worker")

    # Newest first, with the limit capping the list.
    second = client.post("/triage", headers=AGENT_HEADERS, json={"alert": DEFAULT_ALERT})
    newest = client.get("/approvals", headers=AGENT_HEADERS).json()
    assert [record["thread_id"] for record in newest] == [second.json()["thread_id"], thread_id]
    assert len(client.get("/approvals?limit=1", headers=AGENT_HEADERS).json()) == 1


def test_eval_scorecard_serves_the_recorded_run_to_reader_credentials(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scorecard is the committed snapshot, readable by either role."""
    _configure_scoped_keys(monkeypatch)
    assert client.get("/evals/scorecard").status_code == 401
    assert client.get("/evals/scorecard", headers=SCOPED_APPROVER_HEADERS).status_code == 200

    served = client.get("/evals/scorecard", headers=AGENT_HEADERS)
    assert served.status_code == 200
    recorded = json.loads((PROJECT_ROOT / "evals" / "scorecard.json").read_text(encoding="utf-8"))
    assert served.json() == recorded
    assert recorded["violations"] == []
    assert recorded["metrics"]["cases"] == len(recorded["results"])

    # Without a recorded run the endpoint says so instead of failing.
    monkeypatch.setattr(main_module, "SCORECARD_JSON", PROJECT_ROOT / "evals" / "missing.json")
    assert client.get("/evals/scorecard", headers=AGENT_HEADERS).status_code == 404


# ---------------------------------------------------------------------------
# User sign-in (OpenID Connect): login redirect, callback, sessions, CSRF
# ---------------------------------------------------------------------------

OIDC_ISSUER = "https://idp.example.com/"
OIDC_CLIENT_ID = "cloudguard-dashboard"
OIDC_CLIENT_SECRET = "test-oidc-client-secret-0001"
OIDC_BASE_URL = "https://cloudguard.example.com"
OIDC_METADATA = {
    "authorization_endpoint": "https://idp.example.com/authorize",
    "token_endpoint": "https://idp.example.com/oauth/token",
    "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
}


def _configure_oidc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLOUDGUARD_OIDC_ISSUER", OIDC_ISSUER)
    monkeypatch.setenv("CLOUDGUARD_OIDC_CLIENT_ID", OIDC_CLIENT_ID)
    monkeypatch.setenv("CLOUDGUARD_OIDC_CLIENT_SECRET", OIDC_CLIENT_SECRET)
    monkeypatch.setenv("CLOUDGUARD_BASE_URL", OIDC_BASE_URL)
    # The ID token is an HS256 JWT; the same long secret signs it in tests.
    monkeypatch.setenv("CLOUDGUARD_JWT_SECRET", JWT_SECRET)


async def _fake_discover(issuer: str) -> dict[str, str]:
    return dict(OIDC_METADATA)


def _id_claims(sub: str = "auth0|user-1", **extra: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": OIDC_ISSUER,
        "aud": OIDC_CLIENT_ID,
        "sub": sub,
        "iat": now,
        "exp": now + 3600,
        "email": "sahla@example.com",
        "email_verified": True,
        "name": "Sahla",
    }
    claims.update(extra)
    return claims


def _id_token(claims: dict[str, Any], *, secret: str = JWT_SECRET, algorithm: str = "HS256", key: Any = None) -> str:
    return pyjwt.encode(claims, key if key is not None else secret, algorithm=algorithm)


def _start_sign_in(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    id_token: str,
    *,
    callback_params: dict[str, str] | None = None,
    exchange_result: dict[str, Any] | None = None,
) -> tuple[Any, Any, dict[str, list[str]], list[dict[str, Any]]]:
    """Drive /auth/login and the callback with a stubbed discovery and token endpoint.

    Returns (login response, callback response, parsed authorize-URL query, exchange calls).
    """
    monkeypatch.setattr(oidc_module, "discover", _fake_discover)
    calls: list[dict[str, Any]] = []

    async def fake_exchange(token_endpoint: str, **kwargs: Any) -> dict[str, Any]:
        calls.append({"endpoint": token_endpoint, **kwargs})
        return exchange_result if exchange_result is not None else {"id_token": id_token, "token_type": "Bearer"}

    monkeypatch.setattr(oidc_module, "exchange_code", fake_exchange)
    login = client.get("/auth/login", follow_redirects=False)
    assert login.status_code == 302, login.text
    query = parse_qs(urlsplit(login.headers["location"]).query)
    params = {"code": "one-time-code", "state": query["state"][0]}
    params.update(callback_params or {})
    callback = client.get("/auth/callback", params=params, follow_redirects=False)
    return login, callback, query, calls


def _set_cookie_values(response: Any, name: str) -> list[str]:
    return [value for key, value in response.headers.multi_items() if key.lower() == "set-cookie" and value.startswith(name + "=")]


def test_account_registration_lives_on_the_sign_in_screen_not_the_landing_page(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The provider's login page already offers sign-up; the landing page has no register button."""
    for oidc_configured in (False, True):
        if oidc_configured:
            _configure_oidc(monkeypatch)
        home = client.get("/")
        assert home.status_code == 200
        assert "/auth/login?intent=register" not in home.text
        assert "Create account" not in home.text
        assert "Create an account" not in home.text
        assert "<!--register-" not in home.text
    # The dashboard sign-in card carries the link, hidden until page script learns
    # from /auth/status that user sign-in is configured.
    assert 'id="sso-register" href="/auth/login?intent=register" hidden' in client.get("/dashboard").text


def test_sign_in_is_off_until_configured(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without OIDC settings the sign-in routes do not exist and the dashboard uses keys."""
    assert client.get("/auth/status").json() == {"oidc": False}
    assert client.get("/auth/login", follow_redirects=False).status_code == 404
    assert client.get("/auth/callback", follow_redirects=False).status_code == 404
    assert client.get("/auth/session").status_code == 401

    # A partial or unsafe configuration disables sign-in instead of half-working.
    monkeypatch.setenv("CLOUDGUARD_OIDC_ISSUER", OIDC_ISSUER)
    assert client.get("/auth/status").json() == {"oidc": False}
    _configure_oidc(monkeypatch)
    monkeypatch.setenv("CLOUDGUARD_OIDC_ISSUER", "http://idp.example.com/")
    assert client.get("/auth/status").json() == {"oidc": False}
    monkeypatch.setenv("CLOUDGUARD_OIDC_ISSUER", "https://idp.example.com/")
    assert client.get("/auth/status").json() == {"oidc": True}

    # Behind a public host the base URL must be stated explicitly.
    monkeypatch.setenv("CLOUDGUARD_BASE_URL", "")
    login = client.get("/auth/login", follow_redirects=False)
    assert login.status_code == 500
    assert "CLOUDGUARD_BASE_URL" in login.json()["detail"]


def test_sign_in_login_redirect_binds_state_and_pkce_to_the_browser(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    monkeypatch.setattr(oidc_module, "discover", _fake_discover)

    login = client.get("/auth/login", follow_redirects=False)
    assert login.status_code == 302
    location = urlsplit(login.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == OIDC_METADATA["authorization_endpoint"]
    query = parse_qs(location.query)
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [OIDC_CLIENT_ID]
    assert query["redirect_uri"] == [f"{OIDC_BASE_URL}/auth/callback"]
    assert "openid" in query["scope"][0].split()
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) >= 43
    assert query["prompt"] == ["login"]  # signing out really means signing in again

    # Registration links ask Auth0's login page for its sign-up screen; sign-in links do not.
    signup = client.get("/auth/login?intent=register", follow_redirects=False)
    assert parse_qs(urlsplit(signup.headers["location"]).query)["screen_hint"] == ["signup"]
    assert "screen_hint" not in query
    ignored = client.get("/auth/login?intent=whatever", follow_redirects=False)
    assert "screen_hint" not in parse_qs(urlsplit(ignored.headers["location"]).query)

    # State and verifier ride in one HttpOnly, Secure, SameSite=Lax cookie scoped to /auth.
    state_cookies = _set_cookie_values(login, "cg_oidc")
    assert len(state_cookies) == 1
    cookie = state_cookies[0]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=lax" in cookie.replace("Lax", "lax")
    assert "Path=/auth" in cookie
    assert f"cg_oidc={query['state'][0]}." in cookie

    # The provider endpoint is only contacted when configured and reachable.
    async def broken_discover(issuer: str) -> dict[str, str]:
        raise oidc_module.OidcUnavailable("down")

    monkeypatch.setattr(oidc_module, "discover", broken_discover)
    unavailable = client.get("/auth/login", follow_redirects=False)
    assert unavailable.status_code == 503

    # Silent single sign-on can be requested explicitly; unknown values fall back to login.
    _configure_oidc(monkeypatch)
    monkeypatch.setattr(oidc_module, "discover", _fake_discover)
    monkeypatch.setenv("CLOUDGUARD_OIDC_PROMPT", "none")
    assert "prompt" not in parse_qs(urlsplit(client.get("/auth/login", follow_redirects=False).headers["location"]).query)
    monkeypatch.setenv("CLOUDGUARD_OIDC_PROMPT", "bogus")
    assert parse_qs(urlsplit(client.get("/auth/login", follow_redirects=False).headers["location"]).query)["prompt"] == ["login"]


def test_sign_in_callback_exchanges_code_opens_session_and_grants_approver_read_access(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    token = _id_token(_id_claims())
    login, callback, query, calls = _start_sign_in(client, monkeypatch, token)

    # The exchange uses the one-time code, the same redirect URI, the client
    # credentials, and the PKCE verifier whose S256 hash is the challenge sent at login.
    assert len(calls) == 1
    exchange = calls[0]
    assert exchange["endpoint"] == OIDC_METADATA["token_endpoint"]
    assert exchange["code"] == "one-time-code"
    assert exchange["redirect_uri"] == f"{OIDC_BASE_URL}/auth/callback"
    assert exchange["client_id"] == OIDC_CLIENT_ID
    assert exchange["client_secret"] == OIDC_CLIENT_SECRET
    verifier = exchange["code_verifier"]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    assert challenge == query["code_challenge"][0]

    # Success lands on the dashboard with an HttpOnly session cookie; the state cookie is gone.
    assert callback.status_code == 302
    assert callback.headers["location"] == "/dashboard"
    session_cookies = _set_cookie_values(callback, "cg_session")
    assert len(session_cookies) == 1
    session_cookie = session_cookies[0]
    assert "HttpOnly" in session_cookie and "Secure" in session_cookie and "Path=/" in session_cookie
    assert "SameSite=lax" in session_cookie.replace("Lax", "lax")
    assert "Max-Age=28800" in session_cookie  # default 8 hours
    assert token not in session_cookie  # only an opaque id is stored in the browser
    assert any("cg_oidc=" in value and ("Max-Age=0" in value or "expires=" in value.lower()) for value in _set_cookie_values(callback, "cg_oidc"))

    # The session describes the person without exposing anything secret.
    who = client.get("/auth/session")
    assert who.status_code == 200
    assert who.headers["cache-control"] == "no-store"
    assert who.json() == {"key_id": "sahla@example.com", "name": "Sahla", "roles": ["approver"]}
    assert token not in who.text

    # An approver who signs in can read the queue, the chain verdict and the scorecard...
    assert client.get("/approvals").status_code == 200
    assert client.get("/audit/verify-chain").status_code == 200
    assert client.get("/evals/scorecard").status_code == 200
    me = client.get("/whoami").json()
    assert me == {"key_id": "sahla@example.com", "roles": ["approver"], "kind": "session"}

    # ...but cannot propose work, so a person cannot create and approve their own request.
    refused = client.post("/triage", headers={"Sec-Fetch-Site": "same-origin"}, json={"alert": DEFAULT_ALERT})
    assert refused.status_code == 403
    assert client.get("/approvals").json() == []

    # Reading from a fresh client without the cookie, or with a made-up one, is refused.
    client.cookies.delete("cg_session")
    assert client.get("/auth/session").status_code == 401
    assert client.get("/approvals").status_code == 401
    client.cookies.set("cg_session", "not-a-real-session")
    assert client.get("/approvals").status_code == 401


def test_sign_in_callback_refuses_a_callback_it_did_not_start(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    monkeypatch.setattr(oidc_module, "discover", _fake_discover)
    exchanged: list[str] = []

    async def fake_exchange(token_endpoint: str, **kwargs: Any) -> dict[str, Any]:
        exchanged.append(kwargs["code"])
        return {"id_token": _id_token(_id_claims())}

    monkeypatch.setattr(oidc_module, "exchange_code", fake_exchange)

    # Mismatched state (CSRF / login-fixation attempt).
    login = client.get("/auth/login", follow_redirects=False)
    state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
    wrong = client.get("/auth/callback", params={"code": "c", "state": "forged-state"}, follow_redirects=False)
    assert wrong.status_code == 302 and wrong.headers["location"] == "/dashboard?auth_error=state"
    assert _set_cookie_values(wrong, "cg_session") == []

    # No state cookie at all (callback opened in another browser).
    state_cookie = client.cookies.get("cg_oidc")
    client.cookies.delete("cg_oidc")
    without_cookie = client.get("/auth/callback", params={"code": "c", "state": state}, follow_redirects=False)
    assert without_cookie.headers["location"] == "/dashboard?auth_error=state"

    # A provider-side refusal (user cancelled, access denied).
    client.cookies.set("cg_oidc", state_cookie or "")
    denied = client.get("/auth/callback", params={"error": "access_denied"}, follow_redirects=False)
    assert denied.headers["location"] == "/dashboard?auth_error=provider"

    # Missing code with a valid state.
    no_code = client.get("/auth/callback", params={"state": state}, follow_redirects=False)
    assert no_code.headers["location"] == "/dashboard?auth_error=state"

    # None of those attempts ever reached the token endpoint.
    assert exchanged == []
    assert client.get("/auth/session").status_code == 401

    # A token-endpoint failure is reported as a provider problem, not a crash.
    async def failing_exchange(token_endpoint: str, **kwargs: Any) -> dict[str, Any]:
        raise oidc_module.OidcUnavailable("token endpoint answered 500")

    monkeypatch.setattr(oidc_module, "exchange_code", failing_exchange)
    client.cookies.clear()
    login = client.get("/auth/login", follow_redirects=False)
    state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
    failed = client.get("/auth/callback", params={"code": "c", "state": state}, follow_redirects=False)
    assert failed.headers["location"] == "/dashboard?auth_error=provider"
    assert client.get("/auth/session").status_code == 401


def test_sign_in_opens_no_session_for_a_token_that_fails_verification(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    now = int(time.time())
    bad_tokens = {
        "expired": _id_token(_id_claims(exp=now - 10, iat=now - 3600)),
        "wrong audience": _id_token(_id_claims(aud="another-client")),
        "wrong issuer": _id_token(_id_claims(iss="https://evil-idp.example.com/")),
        "wrong signature": pyjwt.encode(_id_claims(), "some-other-long-secret-0123456789012345678901", algorithm="HS256"),
        "no subject": _id_token({k: v for k, v in _id_claims().items() if k != "sub"}),
        "unknown role": _id_token(_id_claims(roles=["viewer"])),
        "empty role list": _id_token(_id_claims(roles=[])),
        "missing token": "",
    }
    for label, token in bad_tokens.items():
        client.cookies.clear()
        _, callback, _, calls = _start_sign_in(
            client,
            monkeypatch,
            token,
            exchange_result={"id_token": token} if token else {"token_type": "Bearer"},
        )
        assert len(calls) == 1, label
        assert callback.headers["location"] == "/dashboard?auth_error=token", label
        assert _set_cookie_values(callback, "cg_session") == [], label
        assert client.get("/auth/session").status_code == 401, label
        assert client.get("/approvals").status_code == 401, label


def test_sign_in_roles_default_to_approver_and_token_roles_override_the_default(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    same_origin = {"Sec-Fetch-Site": "same-origin"}

    # A deployment that wants sign-in users to propose work sets CLOUDGUARD_OIDC_ROLES=agent.
    monkeypatch.setenv("CLOUDGUARD_OIDC_ROLES", "agent")
    _, callback, _, _ = _start_sign_in(client, monkeypatch, _id_token(_id_claims()))
    assert callback.headers["location"] == "/dashboard"
    assert client.get("/auth/session").json()["roles"] == ["agent"]
    started = client.post("/triage", headers=same_origin, json={"alert": DEFAULT_ALERT})
    assert started.status_code == 200
    thread_id = started.json()["thread_id"]
    # An agent-only user still cannot approve, even with the same-origin header.
    refused = client.post("/triage/approve", headers=same_origin, json={"thread_id": thread_id, "approved": True})
    assert refused.status_code == 403
    assert client.get("/approvals").json()[0]["decision"] == "pending"
    client.cookies.clear()

    # A token that names both roles may propose and approve.
    _, callback, _, _ = _start_sign_in(client, monkeypatch, _id_token(_id_claims(roles=["approver", "agent"])))
    assert client.get("/auth/session").json()["roles"] == ["agent", "approver"]
    started = client.post("/triage", headers=same_origin, json={"alert": DEFAULT_ALERT})
    assert started.status_code == 200
    approved = client.post(
        "/triage/approve", headers=same_origin, json={"thread_id": started.json()["thread_id"], "approved": True}
    )
    assert approved.status_code == 200
    client.cookies.clear()

    # Namespaced cloudguard_roles are recognized.
    monkeypatch.setenv("CLOUDGUARD_OIDC_ROLES", "")
    _configure_oidc(monkeypatch)
    _start_sign_in(client, monkeypatch, _id_token(_id_claims(cloudguard_roles=["cloudguard.approver"])))
    assert client.get("/auth/session").json()["roles"] == ["approver"]
    client.cookies.clear()
    # A plain OIDC scope never grants a role: with the deployment default set to
    # agent, a token whose scope says "approver" still gets only agent.
    monkeypatch.setenv("CLOUDGUARD_OIDC_ROLES", "agent")
    _start_sign_in(client, monkeypatch, _id_token(_id_claims(scope="openid profile email approver")))
    assert client.get("/auth/session").json()["roles"] == ["agent"]


def test_signed_in_approver_decides_under_their_verified_identity_and_blocks_cross_site_posts(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    _configure_scoped_keys(monkeypatch)  # an agent key lets us create work to decide on
    first = client.post("/triage", headers=AGENT_HEADERS, json={"alert": DEFAULT_ALERT})
    assert first.status_code == 200
    first_id = first.json()["thread_id"]
    second = client.post("/triage", headers=AGENT_HEADERS, json={"alert": DEFAULT_ALERT})
    second_id = second.json()["thread_id"]
    client.cookies.clear()

    _, callback, _, _ = _start_sign_in(client, monkeypatch, _id_token(_id_claims()))
    assert callback.headers["location"] == "/dashboard"
    body = {"thread_id": first_id, "approved": True}

    # A state-changing request without proof it came from this origin is refused.
    bare = client.post("/triage/approve", json=body)
    assert bare.status_code == 403
    assert "Cross-site" in bare.json()["detail"]
    foreign = client.post("/triage/approve", headers={"Origin": "https://evil.example"}, json=body)
    assert foreign.status_code == 403
    assert client.get("/approvals?decision=pending").json()[0]["thread_id"] == second_id

    # With Origin matching the deployment, the decision goes through under the email identity.
    via_origin = client.post("/triage/approve", headers={"Origin": OIDC_BASE_URL}, json=body)
    assert via_origin.status_code == 200
    assert via_origin.json()["status"] == "completed"
    decided = client.get("/approvals?decision=approved").json()[0]
    assert decided["approver_id"] == "sahla@example.com"
    assert decided["execution_result"].startswith("Successfully restarted embedding-worker")

    # Sec-Fetch-Site: same-origin is equally good proof (browsers send it on same-origin fetch).
    via_fetch_metadata = client.post(
        "/triage/approve",
        headers={"Sec-Fetch-Site": "same-origin"},
        json={"thread_id": second_id, "approved": False},
    )
    assert via_fetch_metadata.status_code == 200
    rejected = client.get("/approvals?decision=rejected").json()[0]
    assert rejected["approver_id"] == "sahla@example.com"

    # The legacy X-Approver-Id header cannot override a signed-in user's identity.
    client.cookies.clear()
    third = client.post("/triage", headers=AGENT_HEADERS, json={"alert": DEFAULT_ALERT})
    _, callback, _, _ = _start_sign_in(client, monkeypatch, _id_token(_id_claims(sub="auth0|user-2", email="unverified@example.com", email_verified=False, name="Unverified")))
    assert callback.headers["location"] == "/dashboard"
    assert client.get("/auth/session").json()["key_id"] == "auth0|user-2"  # unverified email is not used as identity
    conflicting = client.post(
        "/triage/approve",
        headers={"Sec-Fetch-Site": "same-origin", "X-Approver-Id": "someone-else"},
        json={"thread_id": third.json()["thread_id"], "approved": True},
    )
    assert conflicting.status_code == 403
    accepted = client.post(
        "/triage/approve",
        headers={"Sec-Fetch-Site": "same-origin"},
        json={"thread_id": third.json()["thread_id"], "approved": True},
    )
    assert accepted.status_code == 200
    assert client.get("/approvals?decision=approved").json()[0]["approver_id"] == "auth0|user-2"


def test_sign_out_ends_the_session_on_the_server_and_clears_the_cookie(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_oidc(monkeypatch)
    _, callback, _, _ = _start_sign_in(client, monkeypatch, _id_token(_id_claims()))
    assert callback.headers["location"] == "/dashboard"
    session_value = client.cookies.get("cg_session")
    assert session_value
    assert client.get("/approvals").status_code == 200

    out = client.post("/auth/logout")
    assert out.status_code == 200 and out.json() == {"ok": True}
    clearing = _set_cookie_values(out, "cg_session")
    assert clearing and ("Max-Age=0" in clearing[0] or "expires=" in clearing[0].lower())

    # The old cookie value no longer works, even if someone replays it by hand.
    assert client.get("/auth/session").status_code == 401
    client.cookies.set("cg_session", session_value)
    assert client.get("/auth/session").status_code == 401
    assert client.get("/approvals").status_code == 401


def test_session_store_and_token_expiry_bound_session_lifetime(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sessions expire on their own clock and never outlive the token that opened them."""
    now = [1000.0]
    store = auth_module.SessionStore(clock=lambda: now[0])
    record = auth_module.SessionRecord(
        token="t", jwks_url="", issuer="", audience="", expires_at=1100.0
    )
    sid = store.put(record)
    assert store.get(sid) is record
    now[0] = 1099.0
    assert store.get(sid) is record
    now[0] = 1100.0
    assert store.get(sid) is None
    store.put(record)
    store.clear()
    assert store.get(sid) is None

    # A session's expiry is capped by the ID token's own expiry, whatever the session TTL says.
    _configure_oidc(monkeypatch)
    monkeypatch.setenv("CLOUDGUARD_SESSION_HOURS", "24")
    token = _id_token(_id_claims(exp=int(time.time()) + 300))
    _, callback, _, _ = _start_sign_in(client, monkeypatch, token)
    assert callback.headers["location"] == "/dashboard"
    record = auth_module.sessions.get(client.cookies.get("cg_session"))
    assert record is not None
    assert record.expires_at <= time.time() + 301

    # A stored token that stops verifying (revoked key, expiry) ends the session.
    stored = auth_module.sessions._records[client.cookies.get("cg_session")]
    expired = _id_token(_id_claims(exp=int(time.time()) - 10, iat=int(time.time()) - 3600))
    auth_module.sessions._records[client.cookies.get("cg_session")] = replace(stored, token=expired)
    assert client.get("/auth/session").status_code == 401
    assert client.get("/approvals").status_code == 401


def test_sign_in_accepts_rs256_tokens_from_the_providers_jwks_and_blocks_algorithm_confusion(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    _configure_oidc(monkeypatch)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(pyjwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwks = {"keys": [{**public_jwk, "kid": "idp-key-1", "alg": "RS256", "use": "sig"}]}

    class _FakeJWKClient:
        def __init__(self, keys: dict[str, Any]) -> None:
            self._key_set = pyjwt.PyJWKSet.from_dict(keys)

        def get_signing_key_from_jwt(self, token: str) -> Any:
            return self._key_set[pyjwt.get_unverified_header(token)["kid"]]

    monkeypatch.setattr(auth_module, "_jwk_client", lambda url: _FakeJWKClient(jwks))

    signed = pyjwt.encode(_id_claims(), private_key, algorithm="RS256", headers={"kid": "idp-key-1"})
    _, callback, _, _ = _start_sign_in(client, monkeypatch, signed)
    assert callback.headers["location"] == "/dashboard"
    assert client.get("/auth/session").json()["roles"] == ["approver"]
    client.cookies.clear()

    # An attacker who knows the public key cannot sign an HS256 token with it.
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    forged = _forge_hs256(_id_claims(sub="attacker"), public_pem, kid="idp-key-1")
    _, callback, _, _ = _start_sign_in(client, monkeypatch, forged)
    assert callback.headers["location"] == "/dashboard?auth_error=token"
    assert client.get("/auth/session").status_code == 401

"""Slack Block Kit notifications and signed interaction helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any
from urllib.parse import parse_qs

import httpx

from app.config import load_env

logger = logging.getLogger(__name__)

SLACK_API_URL = "https://slack.com/api/chat.postMessage"
SLACK_SIGNATURE_VERSION = "v0"
SLACK_MAX_TIMESTAMP_SKEW_SECONDS = 300
SLACK_TIMEOUT_SECONDS = 10.0


def get_slack_bot_token() -> str:
    load_env()
    return (os.getenv("SLACK_BOT_TOKEN") or "").strip()


def get_slack_approval_channel() -> str:
    load_env()
    return (os.getenv("SLACK_APPROVAL_CHANNEL") or "").strip()


def get_slack_signing_secret() -> str:
    load_env()
    return (os.getenv("SLACK_SIGNING_SECRET") or "").strip()


def is_slack_notification_configured() -> bool:
    return bool(get_slack_bot_token() and get_slack_approval_channel())


def _format_cost_summary(cost_data: dict[str, Any] | None) -> str:
    if not isinstance(cost_data, dict) or not cost_data:
        return "Unavailable"
    normal = cost_data.get("normal_daily_cost_usd")
    current = cost_data.get("current_daily_cost_usd")
    if normal is not None and current is not None:
        services = ", ".join(str(item) for item in cost_data.get("services") or [])
        prefix = f"{services} " if services else ""
        summary = f"{prefix}daily spend ${normal} -> ${current}"
        multiplier = cost_data.get("spike_multiplier")
        if multiplier is not None:
            summary += f" ({multiplier}x baseline)"
        return summary
    return json.dumps(cost_data, ensure_ascii=False)[:500]


def build_approval_blocks(
    *,
    thread_id: str,
    alert: str,
    cost_data: dict[str, Any] | None,
    target_service: str,
    runbook_id: str | None,
    chunk_id: str | None,
    staleness_warning: str | None,
    expires_at: str,
) -> list[dict[str, Any]]:
    """Build the Block Kit blocks for an approval request."""
    warning_suffix = (
        f"\n:warning: *Staleness warning:* {staleness_warning}"
        if staleness_warning
        else ""
    )
    cost_summary = _format_cost_summary(cost_data)
    return [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "CloudGuard AI — Remediation Approval Required",
                "emoji": True,
            },
        },
        {
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": f"*Alert*\n{alert[:1000] or 'n/a'}",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Target service*\n`{target_service or 'unknown'}`",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Correlated cost spike*\n{cost_summary}",
                },
                {
                    "type": "mrkdwn",
                    "text": (
                        f"*Matched runbook*\n`{runbook_id or 'none'}` / "
                        f"`{chunk_id or 'none'}`{warning_suffix}"
                    ),
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Approval expires at*\n`{expires_at}`",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Thread*\n`{thread_id}`",
                },
            ],
        },
        {
            "type": "actions",
            "block_id": f"cloudguard_approval_{thread_id}",
            "elements": [
                {
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": "Approve Remediation",
                    },
                    "style": "primary",
                    "action_id": "approve_remediation",
                    "value": thread_id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Reject"},
                    "style": "danger",
                    "action_id": "reject_remediation",
                    "value": thread_id,
                },
            ],
        },
    ]


async def send_approval_request(
    *,
    thread_id: str,
    alert: str,
    cost_data: dict[str, Any] | None,
    target_service: str,
    runbook_id: str | None,
    chunk_id: str | None,
    staleness_warning: str | None,
    expires_at: str,
) -> dict[str, Any] | None:
    """Post an approval message to Slack when configured; otherwise no-op."""
    token = get_slack_bot_token()
    channel = get_slack_approval_channel()
    if not token or not channel:
        return None

    payload = {
        "channel": channel,
        "text": (
            f"CloudGuard approval required for {target_service or 'unknown service'}"
        ),
        "blocks": build_approval_blocks(
            thread_id=thread_id,
            alert=alert,
            cost_data=cost_data,
            target_service=target_service,
            runbook_id=runbook_id,
            chunk_id=chunk_id,
            staleness_warning=staleness_warning,
            expires_at=expires_at,
        ),
    }
    try:
        async with httpx.AsyncClient(timeout=SLACK_TIMEOUT_SECONDS) as client:
            response = await client.post(
                SLACK_API_URL,
                headers={"Authorization": f"Bearer {token}"},
                json=payload,
            )
            data = response.json()
    except Exception as exc:
        logger.warning("Slack approval notification failed: %s", exc)
        return None

    if not data.get("ok"):
        logger.warning("Slack chat.postMessage error: %s", data.get("error"))
        return None
    logger.info(
        "Sent Slack approval request for thread %s (ts=%s)",
        thread_id,
        data.get("ts"),
    )
    return data


def verify_slack_signature(
    body: bytes,
    timestamp: str | None,
    signature: str | None,
) -> bool:
    """Verify Slack X-Slack-Signature and reject timestamps older than 5 minutes."""
    secret = get_slack_signing_secret()
    if not secret or not timestamp or not signature:
        return False
    try:
        timestamp_int = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(time.time() - timestamp_int) > SLACK_MAX_TIMESTAMP_SKEW_SECONDS:
        return False

    base_string = f"{SLACK_SIGNATURE_VERSION}:{timestamp}:".encode("utf-8") + body
    expected = f"{SLACK_SIGNATURE_VERSION}=" + hmac.new(
        secret.encode("utf-8"), base_string, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def parse_slack_interaction_payload(
    body: bytes, content_type: str | None = None
) -> dict[str, Any]:
    """Parse Slack's form-encoded ``payload=`` or JSON interaction body."""
    text = body.decode("utf-8", errors="replace")
    if "application/json" in (content_type or "").lower():
        data = json.loads(text)
    else:
        form = parse_qs(text, keep_blank_values=True)
        values = form.get("payload")
        if not values:
            raise ValueError("Missing Slack 'payload' field")
        data = json.loads(values[0])
    if not isinstance(data, dict):
        raise ValueError("Slack interaction payload must be a JSON object")
    return data


def extract_slack_decision(
    payload: dict[str, Any],
) -> tuple[str, bool, str | None, str]:
    """Return (thread_id, approved, response_url, authoritative approver_id)."""
    actions = payload.get("actions") or []
    if not isinstance(actions, list) or not actions:
        raise ValueError("Slack interaction is missing actions")
    action = actions[0] or {}
    action_id = str(action.get("action_id") or "")
    if action_id == "approve_remediation":
        approved = True
    elif action_id == "reject_remediation":
        approved = False
    else:
        raise ValueError(f"Unsupported Slack action: {action_id!r}")

    thread_id = str(action.get("value") or "").strip()
    if not thread_id:
        raise ValueError("Slack action value is missing thread_id")

    user = payload.get("user") or {}
    user_id = str(user.get("id") or "").strip()
    if not user_id:
        raise ValueError("Slack interaction is missing a verified user id")
    username = (
        str(user.get("username") or user.get("name") or "").strip().lstrip("@")
    )
    approver_id = f"slack:{user_id}" + (f":@{username}" if username else "")

    response_url_value = payload.get("response_url")
    response_url = (
        response_url_value.strip()
        if isinstance(response_url_value, str) and response_url_value.strip()
        else None
    )
    return thread_id, approved, response_url, approver_id


async def update_slack_response(
    response_url: str | None,
    outcome_text: str,
    *,
    detail: str | None = None,
    thread_id: str | None = None,
    approver_id: str | None = None,
) -> bool:
    """Replace the original Slack message with the final approval outcome."""
    if not response_url:
        return False

    text = outcome_text + (f" — {detail}" if detail else "")
    fields = [f"*Outcome:* {outcome_text}"]
    if detail:
        fields.append(f"*Detail:* {detail}")
    if approver_id:
        fields.append(f"*Approver:* `{approver_id}`")
    if thread_id:
        fields.append(f"*Thread:* `{thread_id}`")
    payload = {
        "replace_original": True,
        "text": text,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"CloudGuard AI — {outcome_text}",
                },
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "\n".join(fields)},
            },
        ],
    }
    try:
        async with httpx.AsyncClient(timeout=SLACK_TIMEOUT_SECONDS) as client:
            response = await client.post(response_url, json=payload)
            if response.status_code >= 400:
                logger.warning(
                    "Slack response_url update failed with HTTP %s",
                    response.status_code,
                )
                return False
            return True
    except Exception as exc:
        logger.warning("Slack response_url update failed: %s", exc)
        return False

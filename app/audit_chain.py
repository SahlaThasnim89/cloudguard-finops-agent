"""Tamper-evident hash chain for the ``approval_audit_logs`` table.

Every audit row stores a ``row_hash`` computed over its immutable request
columns together with the previous row's ``row_hash`` (``prev_hash``), so the
log forms a chain in insertion order: altering any covered value, or
reordering/deleting-and-reinserting rows, breaks the link. Because the approval
decision is written later, it gets its own ``decision_hash`` anchored to the
row hash.

The functions here are pure so the same canonicalization is used when a row is
written and when the chain is verified, by both the PostgreSQL store and the
in-memory store.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64
FINAL_DECISIONS = frozenset({"approved", "rejected", "expired"})

# Frozen request columns covered by row_hash (everything the audit trigger
# locks at insert time, i.e. the "what was asked" part of the record).
HASHED_COLUMNS: tuple[str, ...] = (
    "thread_id",
    "alert",
    "cost_data",
    "logs_snapshot",
    "runbook_id",
    "chunk_id",
    "runbook_passage",
    "root_cause",
    "target_service",
    "proposed_action",
    "expires_at",
    "created_at",
    "runbook_is_stale",
    "staleness_warning",
    "runbook_version",
    "runbook_content_hash",
    "last_verified_at",
)
# Decision columns covered by decision_hash (the "who decided what" part).
DECISION_HASH_COLUMNS: tuple[str, ...] = (
    "decision",
    "approver_id",
    "execution_result",
    "drift_reason",
    "decided_at",
)
# Columns that must be loaded to verify a chain.
CHAIN_COLUMNS: tuple[str, ...] = ("id", *HASHED_COLUMNS, *DECISION_HASH_COLUMNS, "row_hash", "prev_hash", "decision_hash")

_TIMESTAMP_COLUMNS = frozenset({"expires_at", "created_at", "last_verified_at", "decided_at"})


def as_utc(value: datetime | str) -> datetime:
    """Return an aware UTC datetime from a datetime or ISO-8601 string."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _canonical(column: str, value: Any) -> Any:
    """Normalize a column value so it hashes identically before and after storage."""
    if value is None or column not in _TIMESTAMP_COLUMNS:
        return value
    return as_utc(value).isoformat()


def _canonical_json(row: Mapping[str, Any], columns: Sequence[str]) -> str:
    payload = {column: _canonical(column, row.get(column)) for column in columns}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(*parts: str) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8"))
        digest.update(b"\x1f")
    return digest.hexdigest()


def compute_row_hash(row: Mapping[str, Any], prev_hash: str) -> str:
    """Hash the request columns of ``row`` together with the previous row's hash."""
    return _sha256(prev_hash or GENESIS_HASH, _canonical_json(row, HASHED_COLUMNS))


def compute_decision_hash(row: Mapping[str, Any]) -> str:
    """Hash the decision columns of ``row``, anchored to its row hash."""
    return _sha256(row.get("row_hash") or "", _canonical_json(row, DECISION_HASH_COLUMNS))


def verify_chain(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Verify row hashes, chain links, and decision hashes in insertion order.

    Rows without a ``row_hash`` predate the chain and are reported as legacy
    rather than as failures; the chain starts at the first hashed row.
    """
    ordered = sorted(rows, key=lambda row: row.get("id") or 0)
    hashed = [row for row in ordered if row.get("row_hash")]
    errors: list[dict[str, Any]] = []
    verified_decisions = 0
    previous_hash = GENESIS_HASH

    for row in hashed:
        where = {"id": row.get("id"), "thread_id": row.get("thread_id")}
        stored_prev = row.get("prev_hash") or GENESIS_HASH
        if compute_row_hash(row, stored_prev) != row["row_hash"]:
            errors.append({**where, "reason": "row_hash_mismatch"})
        if stored_prev != previous_hash:
            errors.append(
                {
                    **where,
                    "reason": "chain_link_mismatch",
                    "expected_prev_hash": previous_hash,
                }
            )
        if row.get("decision") in FINAL_DECISIONS:
            if not row.get("decision_hash"):
                errors.append({**where, "reason": "decision_hash_missing"})
            elif compute_decision_hash(row) != row["decision_hash"]:
                errors.append({**where, "reason": "decision_hash_mismatch"})
            else:
                verified_decisions += 1
        previous_hash = row["row_hash"]

    return {
        "valid": not errors,
        "rows": len(ordered),
        "hashed_rows": len(hashed),
        "legacy_unhashed_rows": len(ordered) - len(hashed),
        "verified_decisions": verified_decisions,
        "first_break": errors[0] if errors else None,
        "errors": errors,
    }

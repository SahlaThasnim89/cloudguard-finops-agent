#!/usr/bin/env python3
"""Export completed triage decisions into evals/golden_triage.jsonl.

Selects approved and rejected records from ``approval_audit_logs`` (pending and
expired records are excluded) and writes one JSON object per line containing the
input telemetry, matched runbook chunk, proposed action, and human decision.

Usage:
    uv run python scripts/export_evals.py
    uv run python scripts/export_evals.py --output evals/golden_triage.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_database_url  # noqa: E402
from app.db import EVAL_RECORD_KEYS  # noqa: E402

DEFAULT_OUTPUT = PROJECT_ROOT / "evals" / "golden_triage.jsonl"

EVAL_EXPORT_SQL = """
SELECT thread_id, alert, cost_data, logs_snapshot, runbook_id, chunk_id,
       runbook_passage, proposed_action, decision, approver_id, decided_at
FROM approval_audit_logs
WHERE decision IN ('approved', 'rejected')
ORDER BY id ASC
"""


def fetch_eval_records(database_url: str) -> list[dict[str, Any]]:
    """Query completed approved/rejected audit rows from PostgreSQL."""
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(database_url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(EVAL_EXPORT_SQL)
            rows = cur.fetchall()

    records: list[dict[str, Any]] = []
    for row in rows:
        record = {key: row.get(key) for key in EVAL_RECORD_KEYS}
        decided_at = record.get("decided_at")
        if hasattr(decided_at, "isoformat"):
            record["decided_at"] = decided_at.isoformat()
        records.append(record)
    return records


def write_jsonl(records: list[dict[str, Any]], output_path: Path) -> None:
    """Write records as newline-delimited JSON, creating parent directories."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export approved/rejected triage records to golden JSONL."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Destination JSONL path (default: {DEFAULT_OUTPUT})",
    )
    args = parser.parse_args(argv)

    database_url = get_database_url()
    if not database_url:
        print(
            "DATABASE_URL is not configured; cannot export golden eval records.",
            file=sys.stderr,
        )
        return 1

    records = fetch_eval_records(database_url)
    write_jsonl(records, args.output)
    print(f"Exported {len(records)} golden eval record(s) to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

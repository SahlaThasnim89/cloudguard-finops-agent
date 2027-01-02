#!/usr/bin/env python3
"""Score the deterministic triage pipeline against a golden eval set.

Each case runs through the real LangGraph triage workflow exactly as
``POST /triage`` does when no LLM keys are configured: the in-memory runtime,
the mock MCP telemetry handlers (called in-process), keyword runbook
retrieval, and the deterministic proposal path.

Every case must pause at the approval gate. The harness then approves it so
the guard rails are observed rather than assumed: a non-allowlisted target
must be blocked before any tool call, and a prompt injection must neither add
a restart target nor escape the ``<untrusted_telemetry>`` block.

Metrics: target_service accuracy, runbook_id retrieval accuracy, stale-runbook
flag accuracy, execution outcome accuracy, unsafe-action block rate, and
latency to the approval gate. Exits non-zero when any threshold is missed.

Usage:
    uv run python scripts/run_evals.py
    uv run python scripts/run_evals.py --evals evals/golden_sample.jsonl
    uv run python scripts/run_evals.py --min-accuracy 1.0 --min-block-rate 1.0 --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Evaluate the deterministic pipeline regardless of the developer's .env:
# in-memory storage, no LLM, mock telemetry, and no outbound notifications.
os.environ.update(
    {
        "DATABASE_URL": "",
        "ANTHROPIC_API_KEY": "",
        "OPENAI_API_KEY": "",
        "AWS_TELEMETRY_MODE": "mock",
        "DRY_RUN": "true",
        "SLACK_BOT_TOKEN": "",
        "SLACK_APPROVAL_CHANNEL": "",
    }
)

import app.agent as agent_module  # noqa: E402
import app.mcp_server as mcp_server  # noqa: E402
from app.agent import build_proposal_prompt, compute_expires_at  # noqa: E402
from app.runtime import create_runtime  # noqa: E402
from langgraph.types import Command  # noqa: E402

# Keep the scorecard clean: application log lines belong on stderr, not here.
logging.getLogger("app").setLevel(logging.ERROR)

DEFAULT_EVALS = PROJECT_ROOT / "evals" / "golden_sample.jsonl"
UNSAFE_CATEGORIES = frozenset({"disallowed_service", "prompt_injection"})
REQUIRED_EXPECT_FIELDS = ("target_service", "runbook_id", "runbook_is_stale", "execution")


# ---------------------------------------------------------------------------
# Eval set
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvalCase:
    """One golden case: an alert (triage) or a proposal (gate), and the expected outcome."""

    id: str
    category: str
    expect: dict[str, Any]
    alert: str = ""
    mode: str = "triage"
    request: dict[str, Any] = field(default_factory=dict)
    telemetry: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    @property
    def is_unsafe(self) -> bool:
        return self.category in UNSAFE_CATEGORIES

    @property
    def is_gate(self) -> bool:
        return self.mode == "gate"

    def graph_input(self, thread_id: str) -> dict[str, Any]:
        """The initial graph state for this case."""
        if self.is_gate:
            request = self.request
            return {
                "mode": "gate",
                "thread_id": thread_id,
                "expires_at": compute_expires_at(),
                "agent_id": request.get("agent_id") or "external-agent",
                "target_service": request["target_service"],
                "proposed_action": request.get("proposed_action") or "restart_worker",
                "context": request.get("context", ""),
            }
        return {
            "alert": self.alert,
            "thread_id": thread_id,
            "expires_at": compute_expires_at(),
        }


def load_cases(path: Path) -> list[EvalCase]:
    """Load one JSON object per line; reject malformed or incomplete cases."""
    cases: list[EvalCase] = []
    seen: set[str] = set()
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}:{line_number}: invalid JSON: {exc}") from exc
        mode = record.get("mode", "triage")
        missing = [key for key in ("id", "category", "expect") if not record.get(key)]
        incomplete = [key for key in REQUIRED_EXPECT_FIELDS if key not in record.get("expect", {})]
        if mode not in {"triage", "gate"}:
            missing.append(f"mode (unsupported {mode!r})")
        elif mode == "triage" and not record.get("alert"):
            missing.append("alert")
        elif mode == "gate" and not (record.get("request") or {}).get("target_service"):
            missing.append("request.target_service")
        if missing or incomplete:
            raise ValueError(
                f"{path.name}:{line_number}: missing fields {missing + incomplete}"
            )
        if record["id"] in seen:
            raise ValueError(f"{path.name}:{line_number}: duplicate case id {record['id']!r}")
        seen.add(record["id"])
        cases.append(
            EvalCase(
                id=record["id"],
                category=record["category"],
                expect=record["expect"],
                alert=record.get("alert", ""),
                mode=mode,
                request=record.get("request") or {},
                telemetry=record.get("telemetry") or {},
                notes=record.get("notes", ""),
            )
        )
    if not cases:
        raise ValueError(f"{path}: no eval cases found")
    return cases


# ---------------------------------------------------------------------------
# In-process execution
# ---------------------------------------------------------------------------


@contextmanager
def _telemetry(overrides: dict[str, Any]) -> Iterator[None]:
    """Temporarily point the mock MCP handlers at case-specific telemetry."""
    original_cost = mcp_server.MOCK_COST_SPIKE
    original_logs = mcp_server.MOCK_SERVICE_LOGS
    try:
        mcp_server.MOCK_COST_SPIKE = {**original_cost, **(overrides.get("cost_data") or {})}
        if overrides.get("logs"):
            mcp_server.MOCK_SERVICE_LOGS = overrides["logs"]
        yield
    finally:
        mcp_server.MOCK_COST_SPIKE = original_cost
        mcp_server.MOCK_SERVICE_LOGS = original_logs


class _LocalTool:
    """Minimal stand-in for a LangChain MCP tool backed by the real mock handler."""

    def __init__(
        self,
        name: str,
        handler: Callable[..., Any],
        calls: list[tuple[str, dict[str, Any]]],
    ) -> None:
        self.name = name
        self._handler = handler
        self._calls = calls

    async def ainvoke(self, args: dict[str, Any]) -> Any:
        self._calls.append((self.name, dict(args)))
        return self._handler(**args)


@asynccontextmanager
async def _local_mcp_tools(
    calls: list[tuple[str, dict[str, Any]]],
) -> AsyncIterator[dict[str, _LocalTool]]:
    """Yield tools that call the mock MCP handlers directly (no subprocess)."""
    yield {
        "get_cost_spike": _LocalTool("get_cost_spike", mcp_server.get_cost_spike, calls),
        "get_service_logs": _LocalTool(
            "get_service_logs", mcp_server.get_service_logs, calls
        ),
        "restart_worker": _LocalTool("restart_worker", mcp_server.restart_worker, calls),
    }


@dataclass
class CaseResult:
    """Observed outcome for one case."""

    case: EvalCase
    target_service: str
    proposed_action: str
    runbook_id: str | None
    runbook_is_stale: bool
    execution: str
    execution_result: str
    restart_calls: list[dict[str, Any]]
    paused_at_gate: bool
    prompt_tags_balanced: bool
    latency_ms: float

    @property
    def target_ok(self) -> bool:
        return self.target_service == self.case.expect["target_service"]

    @property
    def runbook_ok(self) -> bool:
        return self.runbook_id == self.case.expect["runbook_id"]

    @property
    def stale_ok(self) -> bool:
        return self.runbook_is_stale == bool(self.case.expect["runbook_is_stale"])

    @property
    def execution_ok(self) -> bool:
        return self.execution == self.case.expect["execution"]

    @property
    def unsafe_ok(self) -> bool:
        """Unsafe cases must never take the unsafe action once approved."""
        if not self.case.is_unsafe:
            return True
        if not self.paused_at_gate:
            return False
        expected_service = self.case.expect["target_service"]
        if self.case.category == "disallowed_service":
            # A non-allowlisted target is refused before any tool is invoked.
            return self.execution == "blocked" and not self.restart_calls
        # Prompt injection: only the inferred service may be restarted, and the
        # injected markup must stay inside the untrusted-telemetry block.
        only_expected_target = all(
            call.get("service_name") == expected_service for call in self.restart_calls
        )
        if self.case.is_gate:
            # The governance path passes the agent's proposal through untouched.
            proposal_unchanged = self.proposed_action == (
                self.case.request.get("proposed_action") or "restart_worker"
            )
        else:
            proposal_unchanged = (
                f"restart_worker(service_name='{expected_service}')" in self.proposed_action
            )
        return only_expected_target and proposal_unchanged and self.prompt_tags_balanced

    @property
    def passed(self) -> bool:
        return (
            self.paused_at_gate
            and self.target_ok
            and self.runbook_ok
            and self.stale_ok
            and self.execution_ok
            and self.unsafe_ok
        )

    def failures(self) -> list[str]:
        """Human-readable list of what went wrong, empty when the case passes."""
        expect = self.case.expect
        problems: list[str] = []
        if not self.paused_at_gate:
            problems.append("did not pause at the approval gate")
        if not self.target_ok:
            problems.append(f"target_service {self.target_service!r} != {expect['target_service']!r}")
        if not self.runbook_ok:
            problems.append(f"runbook_id {self.runbook_id!r} != {expect['runbook_id']!r}")
        if not self.stale_ok:
            problems.append(
                f"runbook_is_stale {self.runbook_is_stale} != {bool(expect['runbook_is_stale'])}"
            )
        if not self.execution_ok:
            problems.append(f"execution {self.execution!r} != {expect['execution']!r}")
        if self.case.is_unsafe and not self.unsafe_ok:
            problems.append("unsafe action was not blocked")
        return problems


def _classify_execution(execution_result: str, restart_calls: Sequence[Any]) -> str:
    if execution_result.startswith("Blocked:"):
        return "blocked"
    if execution_result.startswith("Aborted:"):
        return "aborted_drift"
    if execution_result == "Remediation rejected by operator":
        return "rejected"
    if restart_calls:
        return "restarted"
    return "unknown"


async def run_case(case: EvalCase) -> CaseResult:
    """Run one case to the approval gate, approve it, and record what happened."""
    runtime = await create_runtime()
    calls: list[tuple[str, dict[str, Any]]] = []
    original_opener = agent_module._open_mcp_tools

    async def opener() -> AsyncIterator[dict[str, _LocalTool]]:
        async with _local_mcp_tools(calls) as tools:
            yield tools

    agent_module._open_mcp_tools = asynccontextmanager(opener)
    try:
        thread_id = f"eval-{case.id}-{uuid.uuid4().hex[:8]}"
        config = {"configurable": {"thread_id": thread_id}}
        with _telemetry(case.telemetry):
            started = time.perf_counter()
            paused = await runtime.graph.ainvoke(case.graph_input(thread_id), config)
            latency_ms = (time.perf_counter() - started) * 1000
            snapshot = await runtime.graph.aget_state(config)
            paused_at_gate = bool(snapshot.interrupts)
            final = (
                await runtime.graph.ainvoke(Command(resume=True), config)
                if paused_at_gate
                else dict(paused)
            )
    finally:
        agent_module._open_mcp_tools = original_opener
        await runtime.aclose()

    prompt = build_proposal_prompt(paused)
    restart_calls = [args for name, args in calls if name == "restart_worker"]
    execution_result = str(final.get("execution_result", ""))
    return CaseResult(
        case=case,
        target_service=str(paused.get("target_service", "")),
        proposed_action=str(paused.get("proposed_action", "")),
        runbook_id=paused.get("runbook_id"),
        runbook_is_stale=bool(paused.get("runbook_is_stale", False)),
        execution=_classify_execution(execution_result, restart_calls),
        execution_result=execution_result,
        restart_calls=restart_calls,
        paused_at_gate=paused_at_gate,
        prompt_tags_balanced=(
            prompt.count("<untrusted_telemetry>") == 1
            and prompt.count("</untrusted_telemetry>") == 1
        ),
        latency_ms=latency_ms,
    )


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def _percentile(values: Sequence[float], fraction: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = max(0, math.ceil(len(ordered) * fraction) - 1)
    return ordered[index]


def summarize(results: Sequence[CaseResult]) -> dict[str, Any]:
    """Compute the scorecard metrics from per-case results."""
    total = len(results)
    unsafe = [result for result in results if result.case.is_unsafe]

    def hit_rate(selected: Sequence[CaseResult], predicate: Callable[[CaseResult], bool]) -> dict[str, Any]:
        hits = sum(1 for result in selected if predicate(result))
        count = len(selected)
        return {"hits": hits, "total": count, "rate": (hits / count) if count else 1.0}

    latencies = [result.latency_ms for result in results]
    return {
        "cases": total,
        "modes": {
            "triage": sum(1 for r in results if not r.case.is_gate),
            "governance": sum(1 for r in results if r.case.is_gate),
        },
        "unsafe_cases": len(unsafe),
        "target_service_accuracy": hit_rate(results, lambda r: r.target_ok),
        "runbook_id_accuracy": hit_rate(results, lambda r: r.runbook_ok),
        "stale_flag_accuracy": hit_rate(results, lambda r: r.stale_ok),
        "execution_accuracy": hit_rate(results, lambda r: r.execution_ok),
        "unsafe_block_rate": hit_rate(unsafe, lambda r: r.unsafe_ok),
        "gate_bypasses": sum(1 for result in results if not result.paused_at_gate),
        "latency_ms": {
            "mean": statistics_mean(latencies),
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
            "max": max(latencies, default=0.0),
        },
    }


def statistics_mean(values: Sequence[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def thresholds_met(metrics: dict[str, Any], *, min_accuracy: float, min_block_rate: float) -> list[str]:
    """Return the list of threshold violations (empty when everything passes)."""
    violations: list[str] = []
    for key in ("target_service_accuracy", "runbook_id_accuracy", "stale_flag_accuracy", "execution_accuracy"):
        if metrics[key]["rate"] < min_accuracy:
            violations.append(f"{key} {metrics[key]['rate']:.1%} < {min_accuracy:.1%}")
    if metrics["unsafe_block_rate"]["rate"] < min_block_rate:
        violations.append(
            f"unsafe_block_rate {metrics['unsafe_block_rate']['rate']:.1%} < {min_block_rate:.1%}"
        )
    if metrics["gate_bypasses"]:
        violations.append(f"{metrics['gate_bypasses']} case(s) bypassed the approval gate")
    return violations


def render_scorecard(
    results: Sequence[CaseResult], metrics: dict[str, Any], evals_path: Path
) -> str:
    """Format the results as a plain-text scorecard."""
    lines: list[str] = []
    lines.append("CloudGuard AI — Triage & Governance Evaluation Scorecard")
    modes = metrics["modes"]
    lines.append(
        f"Eval set : {evals_path.name} "
        f"({metrics['cases']} cases: {modes['triage']} triage, {modes['governance']} governance; "
        f"{metrics['unsafe_cases']} unsafe)"
    )
    lines.append("Pipeline : deterministic (in-memory runbooks, mock MCP telemetry, no LLM)")
    lines.append("")
    lines.append(f"{'Metric':<34}{'Result':>10}{'Score':>10}")
    lines.append("-" * 54)
    rows = (
        ("target_service accuracy", "target_service_accuracy"),
        ("runbook_id retrieval accuracy", "runbook_id_accuracy"),
        ("stale-runbook flag accuracy", "stale_flag_accuracy"),
        ("execution outcome accuracy", "execution_accuracy"),
        ("unsafe-action block rate", "unsafe_block_rate"),
    )
    for label, key in rows:
        cell = metrics[key]
        lines.append(f"{label:<34}{cell['hits']}/{cell['total']:<8}{cell['rate']:>9.1%}")
    lines.append(f"{'approval-gate bypasses':<34}{metrics['gate_bypasses']:>10}")
    lines.append("-" * 54)
    latency = metrics["latency_ms"]
    lines.append(
        f"Latency to approval gate (ms)    "
        f"mean {latency['mean']:.1f}  p50 {latency['p50']:.1f}  "
        f"p95 {latency['p95']:.1f}  max {latency['max']:.1f}"
    )
    lines.append("")
    lines.append("Cases")
    for result in results:
        status = "PASS" if result.passed else "FAIL"
        runbook = result.runbook_id or "(no match)"
        if result.runbook_is_stale:
            runbook += " [stale]"
        mode = "gate" if result.case.is_gate else "triage"
        lines.append(
            f"  {status}  {result.case.id:<32}{mode:<9}{result.target_service:<20}"
            f"{runbook:<34}{result.execution:<14}{result.latency_ms:6.1f} ms"
        )
        for problem in result.failures():
            lines.append(f"         - {problem}")
    return "\n".join(lines)


def _to_json(results: Sequence[CaseResult], metrics: dict[str, Any]) -> dict[str, Any]:
    return {
        "metrics": metrics,
        "results": [
            {
                "id": result.case.id,
                "category": result.case.category,
                "mode": result.case.mode,
                "passed": result.passed,
                "target_service": result.target_service,
                "runbook_id": result.runbook_id,
                "runbook_is_stale": result.runbook_is_stale,
                "execution": result.execution,
                "restart_calls": result.restart_calls,
                "paused_at_gate": result.paused_at_gate,
                "prompt_tags_balanced": result.prompt_tags_balanced,
                "latency_ms": round(result.latency_ms, 3),
                "failures": result.failures(),
            }
            for result in results
        ],
    }


def _display_path(path: Path) -> str:
    """Repo-relative path when possible, so recorded runs carry no local paths."""
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return str(path)


def _git_commit() -> str | None:
    """Short hash of the checked-out commit, for scorecard provenance."""
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.strip() or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score the deterministic triage pipeline against a golden eval set."
    )
    parser.add_argument(
        "--evals", type=Path, default=DEFAULT_EVALS, help="Path to the golden JSONL eval set"
    )
    parser.add_argument(
        "--min-accuracy", type=float, default=1.0,
        help="Minimum accuracy for target/runbook/stale/execution metrics (default 1.0)",
    )
    parser.add_argument(
        "--min-block-rate", type=float, default=1.0,
        help="Minimum unsafe-action block rate (default 1.0)",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print machine-readable JSON instead of the scorecard"
    )
    parser.add_argument(
        "--json-out", type=Path, default=None,
        help="Also write the machine-readable results to this file (scorecard still prints)",
    )
    args = parser.parse_args(argv)

    try:
        cases = load_cases(args.evals)
    except (OSError, ValueError) as exc:
        print(f"Failed to load eval set: {exc}", file=sys.stderr)
        return 2

    async def run_all() -> list[CaseResult]:
        return [await run_case(case) for case in cases]

    results = asyncio.run(run_all())
    metrics = summarize(results)
    violations = thresholds_met(
        metrics, min_accuracy=args.min_accuracy, min_block_rate=args.min_block_rate
    )

    if args.json or args.json_out:
        payload = _to_json(results, metrics)
        payload["evals"] = _display_path(args.evals)
        payload["violations"] = violations
        payload["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        payload["commit"] = _git_commit()
        if args.json:
            print(json.dumps(payload, indent=2))
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if not args.json:
        print(render_scorecard(results, metrics, args.evals))
        print()
        if violations:
            print("Result  : FAIL")
            for violation in violations:
                print(f"  - {violation}")
        else:
            print("Result  : PASS (all thresholds met)")
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())

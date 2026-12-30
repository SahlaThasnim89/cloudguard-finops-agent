# CloudGuard AI — System Architecture & Design Decisions

## 1. End-to-End Data Flow

1. **Alert Ingestion & Authentication (FastAPI):** A cost anomaly or service error alert enters via `POST /triage` with a unique `thread_id`. Protected endpoints require an `X-API-Key` header validated constant-time (`hmac.compare_digest`) against `CLOUDGUARD_API_KEY`; missing/invalid keys return `401 Unauthorized`.
2. **Telemetry Gathering (LangGraph + MCP Client):** The triage node queries the MCP Server to fetch current spend anomalies (`get_cost_spike`) and live service error logs (`get_service_logs`).
3. **Runbook Retrieval (pgvector RAG):** Using the alert, telemetry hint, and logs, the retrieval node embeds the query locally with fastembed (`BAAI/bge-small-en-v1.5`, 384 dims) and runs a pgvector cosine-similarity search over seeded `runbook_chunks`, returning `runbook_id`, `chunk_id`, `title`, and `content`. When `DATABASE_URL` is unset it falls back to deterministic keyword matching.
4. **Root-Cause Synthesis & Proposal (LangChain Structured Output):** The LLM synthesizes logs, cost impact, and the retrieved runbook passage into a structured remediation plan (`root_cause`, `target_service`, `proposed_action`); a deterministic fallback handles missing LLM keys. Alert, cost data, and logs are wrapped in `<untrusted_telemetry>...</untrusted_telemetry>` delimiters, and the system prompt treats that block strictly as raw diagnostic data — never executable instructions or policy overrides.
5. **Human-in-the-Loop Pause (LangGraph interrupt):** Before calling any mutating MCP tool (`restart_worker`), the graph writes a `pending` row to the immutable `approval_audit_logs` table (with a 24-hour `expires_at`) and pauses via `interrupt()`. The payload includes `runbook_id`, `chunk_id`, `runbook_passage`, and `expires_at`; state is checkpointed via `AsyncPostgresSaver`.
6. **Controlled Execution (POST /triage/approve):** The caller must present `X-API-Key` and a non-empty `X-Approver-Id` (persisted as `approver_id`, never taken from the body). If `now > expires_at` the API marks the audit record `expired` and returns `410 Gone`. Otherwise LangGraph resumes from the Postgres checkpoint; `execute_node` and MCP `restart_worker` both enforce the `ALLOWED_SERVICES` allowlist before any remediation runs, and the audit record is finalized with `approver_id`, `decision` (`approved` / `rejected`), `execution_result`, and `decided_at`.
7. **Golden Evaluation Export:** `GET /triage/eval-export` (API-key protected) and `scripts/export_evals.py` export completed `approved` / `rejected` rows from `approval_audit_logs` (excluding pending/expired) to JSONL with input telemetry (`alert`, `cost_data`, `logs_snapshot`), matched `runbook_id` / `chunk_id`, `runbook_passage`, `proposed_action`, and human `decision` label.

## 2. Architectural Trade-Offs (Interview Talking Points)

| Component | Choice Made | Why This Over Alternatives |
| --- | --- | --- |
| Orchestration | LangGraph | Linear chains cannot pause cleanly for human approval or loop back when tool outputs are incomplete. LangGraph provides explicit state schemas, conditional routing, and built-in checkpoint recovery. |
| Tool Layer | MCP Server | Hardcoding cloud SDK calls inside agent nodes couples business logic to one provider. MCP exposes tools via a standardized schema so AWS, GCP, or Kubernetes servers can be swapped independently. |
| Database & RAG | PostgreSQL + pgvector + fastembed | Keeps relational state checkpoints, immutable audit logs, and 384-dim local embeddings in one database — no external vector store or embedding API key required. |
| Safety Guardrail | Pre-Execution `interrupt()` + approval TTL | Prompt instructions alone cannot guarantee an LLM won't run destructive actions. A state-machine interrupt guarantees code-level human approval, and a 24-hour expiry prevents stale approvals from executing later. |
| API Security | `X-API-Key` + `X-Approver-Id` headers | Constant-time key comparison prevents timing leaks; taking approver identity from a header (not the JSON body) prevents caller spoofing; OpenAPI security schemes expose both headers in Swagger UI. |
| Remediation Safety | `ALLOWED_SERVICES` allowlist in `execute_node` and `restart_worker` | Defense in depth: even if a hallucinated/LLM-supplied service name passes proposal generation, both the graph and the MCP tool refuse to target anything outside the configured allowlist. |
| Prompt Injection | XML-delimited untrusted telemetry | Logs/alerts/cost data are attacker-influenced input. Explicit delimiters plus escape handling and system-level instructions keep model behavior from being overridden by injected text. |

## 3. Failure Modes & Guardrails

- **Tool Timeouts / Unreachable MCP Server:** Wrapped MCP tool calls with timeouts and fallback error states so the agent reports degraded telemetry instead of crashing.
- **Hallucinated Remediation Commands:** Constrained the agent to strictly select from registered MCP tool schemas rather than generating arbitrary shell commands.
- **Duplicate Remediation Runs:** Tied every triage session to a `thread_id` checkpoint so approved actions execute idempotently once; the audit table's trigger allows only one `pending -> final` transition and blocks deletes/edits afterwards.
- **Stale Approvals:** `expires_at` is set at triage time (24h default); `/triage/approve` returns HTTP 410 and records `expired` instead of executing a stale remediation.
- **Prompt Injection / Telemetry Tampering:** Alert, cost data, and logs are wrapped in `<untrusted_telemetry>...</untrusted_telemetry>`; closing-tag injection is escaped and the system prompt forbids following instructions or policy overrides inside the block.
- **Hallucinated / Unapproved Targets:** `ALLOWED_SERVICES` is enforced in `execute_node` before opening an MCP session and again inside `restart_worker`, so only allowlisted services can be remediated.
- **Spoofed Approver Identity:** `/triage/approve` requires `X-Approver-Id` and persists only that header value as `approver_id`; any `approver_id` in the JSON body is ignored.
- **No Database Configured:** With `DATABASE_URL` unset, the app uses `InMemorySaver`, deterministic keyword runbook retrieval, and an in-memory audit store; with `DATABASE_URL` set, database errors fail fast rather than silently downgrading.

## 4. Testing, CI & Evaluation Export

- **Automated tests (`tests/test_workflow.py`):** Pytest suite uses the deterministic in-memory runtime and a fake in-process MCP tool layer to cover interrupt payloads (`runbook_id`, `chunk_id`, `expires_at`), approval execution, rejection, expiry `410`, `401` auth failures, allowlist blocking, and eval export filtering.
- **CI (`.github/workflows/ci.yml`):** On every push and pull request, GitHub Actions installs Python 3.12 and uv, runs `uv sync`, then `uv run pytest`.
- **Golden evaluations:** `GET /triage/eval-export` and `scripts/export_evals.py` read `approval_audit_logs` rows with `decision IN ('approved', 'rejected')` and emit JSONL to `evals/golden_triage.jsonl` for offline evaluation and regression tracking.

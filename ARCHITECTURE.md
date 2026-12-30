# CloudGuard AI — System Architecture & Design Decisions

## 1. End-to-End Data Flow

1. **Alert Ingestion (FastAPI):** A cost anomaly or service error alert enters via `POST /triage` with a unique `thread_id`.
2. **Telemetry Gathering (LangGraph + MCP Client):** The triage node queries the MCP Server to fetch current spend anomalies (`get_cost_spike`) and live service error logs (`get_service_logs`).
3. **Runbook Retrieval (pgvector RAG):** Using the alert, telemetry hint, and logs, the retrieval node embeds the query locally with fastembed (`BAAI/bge-small-en-v1.5`, 384 dims) and runs a pgvector cosine-similarity search over seeded `runbook_chunks`, returning `runbook_id`, `chunk_id`, `title`, and `content`. When `DATABASE_URL` is unset it falls back to deterministic keyword matching.
4. **Root-Cause Synthesis & Proposal (LangChain Structured Output):** The LLM synthesizes logs, cost impact, and the retrieved runbook passage into a structured remediation plan (`root_cause`, `target_service`, `proposed_action`); a deterministic fallback handles missing LLM keys.
5. **Human-in-the-Loop Pause (LangGraph interrupt):** Before calling any mutating MCP tool (`restart_worker`), the graph writes a `pending` row to the immutable `approval_audit_logs` table (with a 24-hour `expires_at`) and pauses via `interrupt()`. The payload includes `runbook_id`, `chunk_id`, `runbook_passage`, and `expires_at`; state is checkpointed via `AsyncPostgresSaver`.
6. **Controlled Execution (POST /triage/approve):** If `now > expires_at` the API marks the audit record `expired` and returns `410 Gone`. Otherwise LangGraph resumes from the Postgres checkpoint, invokes the MCP remediation tool when approved, and finalizes the audit record with `approver_id`, `decision` (`approved` / `rejected`), `execution_result`, and `decided_at`.

## 2. Architectural Trade-Offs (Interview Talking Points)

| Component | Choice Made | Why This Over Alternatives |
| --- | --- | --- |
| Orchestration | LangGraph | Linear chains cannot pause cleanly for human approval or loop back when tool outputs are incomplete. LangGraph provides explicit state schemas, conditional routing, and built-in checkpoint recovery. |
| Tool Layer | MCP Server | Hardcoding cloud SDK calls inside agent nodes couples business logic to one provider. MCP exposes tools via a standardized schema so AWS, GCP, or Kubernetes servers can be swapped independently. |
| Database & RAG | PostgreSQL + pgvector + fastembed | Keeps relational state checkpoints, immutable audit logs, and 384-dim local embeddings in one database — no external vector store or embedding API key required. |
| Safety Guardrail | Pre-Execution `interrupt()` + approval TTL | Prompt instructions alone cannot guarantee an LLM won't run destructive actions. A state-machine interrupt guarantees code-level human approval, and a 24-hour expiry prevents stale approvals from executing later. |

## 3. Failure Modes & Guardrails

- **Tool Timeouts / Unreachable MCP Server:** Wrapped MCP tool calls with timeouts and fallback error states so the agent reports degraded telemetry instead of crashing.
- **Hallucinated Remediation Commands:** Constrained the agent to strictly select from registered MCP tool schemas rather than generating arbitrary shell commands.
- **Duplicate Remediation Runs:** Tied every triage session to a `thread_id` checkpoint so approved actions execute idempotently once; the audit table's trigger allows only one `pending -> final` transition and blocks deletes/edits afterwards.
- **Stale Approvals:** `expires_at` is set at triage time (24h default); `/triage/approve` returns HTTP 410 and records `expired` instead of executing a stale remediation.
- **No Database Configured:** With `DATABASE_URL` unset, the app uses `InMemorySaver`, deterministic keyword runbook retrieval, and an in-memory audit store; with `DATABASE_URL` set, database errors fail fast rather than silently downgrading.

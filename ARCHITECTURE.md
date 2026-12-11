# CloudGuard AI — System Architecture & Design Decisions

## 1. End-to-End Data Flow

1. **Alert Ingestion (FastAPI):** A cost anomaly or service error alert enters via `POST /triage` with a unique `thread_id`.
2. **Telemetry Gathering (LangGraph + MCP Client):** The triage node queries the MCP Server to fetch current spend anomalies (`get_cost_spike`) and live service error logs (`get_service_logs`).
3. **Runbook Retrieval (pgvector RAG):** Using the extracted error signature (e.g., HTTP 429 retry loop), the retrieval node searches indexed runbooks in PostgreSQL (pgvector) for verified mitigation steps.
4. **Root-Cause Synthesis & Proposal (LangChain Structured Output):** The LLM synthesizes logs, cost impact, and runbook guidance into a structured remediation plan (`root_cause`, `estimated_savings`, `proposed_tool`, `risk_level`).
5. **Human-in-the-Loop Pause (LangGraph interrupt):** Before calling any mutating MCP tool (`restart_worker`), the graph saves its state snapshot to PostgreSQL and halts execution.
6. **Controlled Execution (POST /triage/approve):** Once an engineer approves the action, LangGraph resumes from the saved checkpoint, invokes the MCP remediation tool, and logs the final outcome.

## 2. Architectural Trade-Offs (Interview Talking Points)

| Component | Choice Made | Why This Over Alternatives |
| --- | --- | --- |
| Orchestration | LangGraph | Linear chains cannot pause cleanly for human approval or loop back when tool outputs are incomplete. LangGraph provides explicit state schemas, conditional routing, and built-in checkpoint recovery. |
| Tool Layer | MCP Server | Hardcoding cloud SDK calls inside agent nodes couples business logic to one provider. MCP exposes tools via a standardized schema so AWS, GCP, or Kubernetes servers can be swapped independently. |
| Database & RAG | PostgreSQL + pgvector | Keeps relational state checkpoints, audit logs, and vector embeddings in a single database — avoiding the operational overhead of maintaining a separate vector store. |
| Safety Guardrail | Pre-Execution `interrupt()` | Prompt instructions alone cannot guarantee an LLM won't run destructive actions. Enforcing a state-machine interrupt guarantees code-level human approval before any write/restart tool executes. |

## 3. Failure Modes & Guardrails

- **Tool Timeouts / Unreachable MCP Server:** Wrapped MCP tool calls with timeouts and fallback error states so the agent reports degraded telemetry instead of crashing.
- **Hallucinated Remediation Commands:** Constrained the agent to strictly select from registered MCP tool schemas rather than generating arbitrary shell commands.
- **Duplicate Remediation Runs:** Tied every triage session to a `thread_id` checkpoint so approved actions execute idempotently once.

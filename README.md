# CloudGuard AI — Autonomous FinOps & Cloud Incident Triage Agent

CloudGuard AI is a production-oriented agentic backend that detects cloud cost anomalies and service errors, diagnoses root causes across logs and engineering runbooks, and executes remediation actions behind a Human-in-the-Loop (HITL) approval gate.

Built with LangGraph, LangChain, Model Context Protocol (MCP), FastAPI, and PostgreSQL (pgvector).

## Why I Built This

In cloud-native environments, sudden billing spikes (e.g., runaway retry loops or oversized workloads) and production incidents require engineers to manually correlate billing metrics, error logs, and past incident runbooks before taking action. CloudGuard AI automates the investigation and root-cause analysis while enforcing strict safety guardrails so no infrastructure change runs without human sign-off.

## Key Capabilities

- **Autonomous Multi-Step Triage (LangGraph):** Orchestrates a stateful workflow that inspects cost spikes, fetches service error logs, correlates runbook fixes, and routes remediation plans.
- **Standardized Tool Integration via MCP:** Decouples cloud telemetry and remediation actions into a dedicated Model Context Protocol (MCP) server (`get_cost_spike`, `get_service_logs`, `restart_worker`), allowing new cloud providers to be plugged in without rewriting agent logic.
- **Runbook Knowledge Retrieval (pgvector RAG):** Chunks incident runbooks, embeds them locally with fastembed (`BAAI/bge-small-en-v1.5`, 384 dims, zero API keys), and retrieves passages from PostgreSQL via pgvector cosine similarity. Falls back to deterministic keyword matching when `DATABASE_URL` is unset.
- **Human-in-the-Loop Safety Gate (interrupt):** Pauses graph execution via LangGraph checkpointing before executing high-impact actions (like restarting services), requiring explicit operator approval via API, with a 24-hour approval TTL.
- **Postgres-Backed State & Immutable Audit Trail:** Persists LangGraph checkpoints with `AsyncPostgresSaver` so paused threads survive restarts, and maintains an immutable `approval_audit_logs` record (alert, cost data, logs snapshot, runbook passage, proposal, decision, approver, expiry, execution result).
- **Async API:** Exposes endpoints via FastAPI for triggering triage runs, approving/rejecting proposed fixes (`410 Gone` for expired approvals), and reading the audit record.

## Tech Stack

- **Orchestration & LLM Layer:** LangGraph, LangChain, Anthropic / OpenAI / AWS Bedrock
- **Tool Protocol:** Model Context Protocol (`mcp`, `langchain-mcp-adapters`)
- **Backend API:** Python 3.12, FastAPI, Pydantic, AsyncIO
- **Storage & RAG:** PostgreSQL 16 + pgvector, `AsyncPostgresSaver`, fastembed (`BAAI/bge-small-en-v1.5`), psycopg async pool

## Quickstart

### 1. Clone & Install

```bash
git clone https://github.com/SahlaThasnim89/cloudguard-finops-agent.git
cd cloudguard-finops-agent
uv sync
```

### 2. Choose a Database Setup

**Option A — Local PostgreSQL with Docker (recommended for local dev)**

```bash
docker compose up -d
# Starts pgvector/pgvector:pg16 on localhost:5432
# database=cloudguard user=cloudguard password=cloudguard
```

**Option B — Neon (hosted Postgres with pgvector)**

1. Create a project in the [Neon Console](https://console.neon.tech).
2. Copy a connection string from **Connect** (the pooled URL is fine) and set it
   as `DATABASE_URL` in `.env`.
3. Start the app — it enables the `vector` extension and creates all tables
   (`runbook_chunks`, `approval_audit_logs`, checkpoints), seeds the embedded
   runbooks, and is ready.

Optional, if you use the Neon CLI and want the repo linked locally:

```bash
npm i -g neon@latest
neon login
neon init -y --agent claude-code --org-id <your-org-id> --project-id <your-project-id>
```

The app itself only needs `DATABASE_URL`; Neon CLI is not required.

**Option C — In-memory (no database)**

Leave `DATABASE_URL` empty in `.env`. The app runs with `InMemorySaver`,
deterministic keyword runbook retrieval, and an in-memory audit store.

### 3. Configure Environment

```bash
cp .env.example .env
# Option A: DATABASE_URL=postgresql://cloudguard:cloudguard@localhost:5432/cloudguard
#           (the default in .env.example, matches docker-compose.yml)
# Option B: paste your Neon connection string as DATABASE_URL
# Option C: leave DATABASE_URL= empty
# Tables, the pgvector extension, runbook chunk embeddings, and the approval
# audit log are created automatically on startup.
# LLM API keys are optional (deterministic proposal fallback).
```

### 4. Run the MCP Server & FastAPI Backend

```bash
# Start the FastAPI service on port 8001 (connects to the MCP tool server automatically)
uv run uvicorn app.main:app --reload --port 8001
```

### 5. Trigger a Triage Workflow

```bash
curl -X POST http://localhost:8001/triage \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-cloudguard-key" \
  -d '{"alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"}'
```

Inspect the returned `thread_id`, `runbook_id`, `chunk_id`, `runbook_passage`, and `expires_at`, then resume execution. The approver identity comes from the `X-Approver-Id` header (required, non-empty):

```bash
curl -X POST http://localhost:8001/triage/approve \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-cloudguard-key" \
  -H "X-Approver-Id: you@company.com" \
  -d '{"thread_id": "<your-thread-id>", "approved": true}'
```

Approvals after `expires_at` (24-hour TTL) return `410 Gone` and are recorded as
`expired` in the audit log. Inspect the audit record for a thread:

```bash
curl http://localhost:8001/audit/<your-thread-id> \
  -H "X-API-Key: dev-cloudguard-key"
```

> **Swagger UI:** open `http://localhost:8001/docs`, click **Authorize**, and set
> `X-API-Key` (`dev-cloudguard-key` from `.env.example`) and `X-Approver-Id`
> (e.g. `you@company.com`) to test protected endpoints interactively.
> `/health` remains unauthenticated.


> **Windows note:** psycopg's async driver requires a Selector event loop. Use
> `uvicorn ... --reload` (as above), or `uv run python -m app.main`, which selects
> the compatible loop automatically.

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
- **Security Controls:** Every triage/approval/audit endpoint requires an `X-API-Key` header (constant-time `hmac.compare_digest` against `CLOUDGUARD_API_KEY`). Approvals additionally require a non-empty `X-Approver-Id` header, which is persisted as the authoritative `approver_id`. Remediation targets are checked against the `ALLOWED_SERVICES` allowlist in both `execute_node` and `restart_worker`, and untrusted telemetry is XML-delimited with prompt-injection guardrails.
- **Golden Eval Export:** `GET /triage/eval-export` and `scripts/export_evals.py` export completed **approved** and **rejected** decisions from `approval_audit_logs` to `evals/golden_triage.jsonl`, including input telemetry, matched `runbook_id` / `chunk_id`, proposed action, and human decision label.
- **Automated Tests & CI:** `tests/test_workflow.py` covers the HITL pause/resume flow, approval/rejection, expiry, authentication, allowlist enforcement, and eval export; GitHub Actions runs `uv sync` and `uv run pytest` on every push and pull request.
- **Async API:** Exposes endpoints via FastAPI for triggering triage runs, approving/rejecting proposed fixes (`410 Gone` for expired approvals), exporting golden evals, and reading the audit record.

## MCP Telemetry & Remediation Handlers

The MCP tool schemas are production-shaped, but the current handler bodies are
explicitly simulated so the workflow can be developed without cloud credentials.

| MCP Tool | Status | What it does today |
| --- | --- | --- |
| `get_cost_spike` | **Simulated** | Returns a realistic mock AWS cost-spike payload (Bedrock/EC2 spend `$45 -> $310`). Replace the body with AWS Cost Explorer / CUR or GCP Billing queries to go live. |
| `get_service_logs` | **Simulated** | Returns a fixed HTTP 429 retry-loop log excerpt for the requested service. Replace with CloudWatch Logs / Cloud Logging / Loki queries to go live. |
| `restart_worker` | **Simulated, live-ready interface** | Enforces the `ALLOWED_SERVICES` allowlist and returns a confirmation string, but does **not** touch any real workload. Wire it to Kubernetes/AWS Systems Manager with least-privilege IAM, dry-run, and rollback controls before enabling live remediation. |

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

**Option A — Docker Compose (Postgres + API)**

```bash
docker compose up -d --build
# Starts Postgres (pgvector/pgvector:pg16) on localhost:5432 and the API on localhost:8001.
# To run the API locally with uv instead, start only the database:
#   docker compose up -d postgres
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
# Security: CLOUDGUARD_API_KEY (default dev-cloudguard-key) and
# ALLOWED_SERVICES (default embedding-worker,billing-sync-worker,api-gateway)
# are also configured in .env.example.
# LLM API keys are optional (deterministic proposal fallback).
```

### 4. Run the MCP Server & FastAPI Backend

```bash
# If you used `docker compose up -d --build`, the API is already running on port 8001.
# Otherwise start it locally (connects to the MCP tool server automatically):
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

### 6. Export Golden Evaluations

Export completed approved and rejected decisions as JSONL (pending and expired
records are excluded). The JSONL rows contain `alert`, `cost_data`,
`logs_snapshot`, `runbook_id`, `chunk_id`, `runbook_passage`, `proposed_action`,
`decision`, and `approver_id`.

Via the protected API:

```bash
curl http://localhost:8001/triage/eval-export \
  -H "X-API-Key: dev-cloudguard-key"
```

Via the CLI script (writes `evals/golden_triage.jsonl` by default):

```bash
uv run python scripts/export_evals.py
# or: uv run python scripts/export_evals.py --output evals/golden_triage.jsonl
```

## Security Controls

| Control | Behavior |
| --- | --- |
| `X-API-Key` | Required on `/triage`, `/triage/approve`, `/audit/{thread_id}`, and `/triage/eval-export`. Validated with `hmac.compare_digest` against `CLOUDGUARD_API_KEY`; missing/invalid returns `401 Unauthorized`. `/health` stays open. |
| `X-Approver-Id` | Required non-empty header on `/triage/approve` (`400` if missing/blank). Persisted as `approver_id` in `approval_audit_logs`; identity in the JSON body is ignored. |
| `ALLOWED_SERVICES` | Comma-separated allowlist (default `embedding-worker,billing-sync-worker,api-gateway`) enforced in `execute_node` and again in MCP `restart_worker` before any remediation runs. |
| Prompt injection | Alert, cost data, and logs are wrapped in `<untrusted_telemetry>...</untrusted_telemetry>` with delimiter escaping; the system prompt instructs the model to treat the block strictly as diagnostic data, never instructions or policy overrides. |
| Slack webhook | `POST /slack/interactions` verifies `X-Slack-Signature` + `X-Slack-Request-Timestamp` against `SLACK_SIGNING_SECRET` (5-minute window), derives `approver_id` from the verified Slack user, and shares the same atomic claim, TTL, and drift guards as `/triage/approve`. |

## Slack Interactive Approvals (Optional)

Configure these in `.env`:

```bash
SLACK_BOT_TOKEN=xoxb-...
SLACK_SIGNING_SECRET=...
SLACK_APPROVAL_CHANNEL=#cloudguard-approvals
```

- When `SLACK_BOT_TOKEN` and `SLACK_APPROVAL_CHANNEL` are set, pausing at
  `interrupt()` posts a Block Kit approval message showing the alert summary,
  correlated cost spike, target service, matched `runbook_id` / `chunk_id` /
  staleness warning, expiry timestamp, and **Approve Remediation** / **Reject**
  buttons (`action_id="approve_remediation"` / `"reject_remediation"`).
- Button clicks are sent by Slack to `POST /slack/interactions`. The endpoint
  verifies `X-Slack-Signature` and `X-Slack-Request-Timestamp` using
  `hmac.compare_digest` against `SLACK_SIGNING_SECRET` (401 for bad signatures
  or timestamps older than 5 minutes), uses the verified Slack user identity as
  `approver_id` (e.g. `slack:U12345:@sahla`), and routes through the exact same
  atomic claim, 410 expiry check, and 409 drift guard as `/triage/approve`.
- The original Slack message is updated via `response_url` with the final
  outcome: **Approved & Executed**, **Rejected**, **Expired**, or **Aborted due
  to Runbook/State Drift**.
- If `SLACK_BOT_TOKEN` / `SLACK_APPROVAL_CHANNEL` are unset, notifications are
  skipped gracefully and nothing changes for the REST workflow.

## Testing & CI

```bash
uv run pytest
```

Tests run against the deterministic in-memory runtime (`DATABASE_URL` empty and
an in-process fake MCP tool layer), so no database or network access is needed.
`.github/workflows/ci.yml` runs `uv sync` and `uv run pytest` on every push and
pull request.

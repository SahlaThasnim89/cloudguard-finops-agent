# CloudGuard AI — Approval & Runbook-Governance Gateway for AI Agents

[![CI](https://github.com/SahlaThasnim89/cloudguard-finops-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/SahlaThasnim89/cloudguard-finops-agent/actions/workflows/ci.yml)

**▶ Live demo: [home](https://cloudguard-ai-vr4c.onrender.com/) · [dashboard](https://cloudguard-ai-vr4c.onrender.com/dashboard) · [API reference](https://cloudguard-ai-vr4c.onrender.com/docs)** — it runs on a free Render instance that sleeps after 15 minutes of inactivity, so the first request can take about 60 seconds to wake it.

CloudGuard AI is a safety-first AI agent governance and human-in-the-loop (HITL) approval gateway that sits between autonomous agents (LangGraph, Claude Code, CrewAI, MCP clients) and high-risk infrastructure actions.

Built with LangGraph, Model Context Protocol (MCP), FastAPI, PostgreSQL (pgvector), and Slack interactive approvals.

## The Problem

Autonomous agents fail in production when tool calls run without deterministic guardrails, grounded standard operating procedures (SOPs), or verifiable human sign-off. A prompt that says "be careful" is not a control. I built CloudGuard AI to enforce the execution boundaries in code:

- **Policy & Allowlist Enforcement (`POST /gate/evaluate`):** Validates proposed tool calls from external agents against `ALLOWED_SERVICES` before anything runs.
- **Versioned Runbook Grounding (pgvector + Markdown SOPs):** Grounds proposed actions in real Markdown runbooks (`runbooks/*.md`), surfaces exact `runbook_id` + `chunk_id` citations, flags stale SOPs (`last_verified_at`), and blocks execution (`409 Conflict`) if a chunk undergoes a breaking edit (numeric thresholds, service names, or commands) or if the service recovers while waiting.
- **Human-in-the-Loop Checkpointing (LangGraph `interrupt()` + Slack):** Pauses execution in `AsyncPostgresSaver` with a 24-hour TTL (`410 Gone`), sends interactive **Approve Remediation** / **Reject** cards to Slack (`X-Slack-Signature` verified), enforces atomic single-claim execution, and logs the exact telemetry snapshot and approver identity in an immutable `approval_audit_logs` table.
- **Reference Workflow Included (`/triage`):** Ships with a complete FinOps & cloud incident triage copilot (`get_cost_spike`, `get_service_logs`, `restart_worker` via MCP), supporting both offline mock mode and optional `AWS_TELEMETRY_MODE=aws_readonly`.

## Live Demo

**[Open the product home page →](https://cloudguard-ai-vr4c.onrender.com/)** · [Dashboard](https://cloudguard-ai-vr4c.onrender.com/dashboard) · [API reference](https://cloudguard-ai-vr4c.onrender.com/docs)

- **What is deployed:** the `main` branch of this repository, built by Render from the `Dockerfile` on every push and connected to a hosted Postgres + pgvector database (see [Deploy](#deploy)).
- **What to expect:** the free instance sleeps after 15 minutes without traffic and takes about 60 seconds to wake on the first request. After that, a triage takes roughly 15 seconds.
- **What you can do there:** read the product introduction at `/` and the full API reference. **Sign in** and **Open dashboard** lead to the sign-in screen, which asks for an account when user sign-in is enabled (its login page also links to sign-up). The deployed service has no public API key, so visitors cannot sign in or call its endpoints. To use the dashboard and run the whole approve-and-execute flow yourself, use the next section; it needs no database or cloud account.

## Architecture — CloudGuard as an Agent Governance Gateway

```mermaid
flowchart LR
    A["External AI Agents<br/>LangGraph · Claude Code<br/>CrewAI · MCP clients"] -->|"POST /gate/evaluate<br/>agent credential"| B["ALLOWED_SERVICES<br/>check"]
    B -->|blocked| B1["403 Forbidden"]
    B -->|allowed| C["Runbook Grounding<br/>pgvector / keyword + staleness"]
    C --> D["LangGraph interrupt()<br/>pending approval_audit_logs<br/>+ Slack Block Kit card"]
    D --> E{"Human decision<br/>approver credential /triage/approve<br/>or signed Slack button"}
    E -->|reject| F["Rejected audit outcome"]
    E -->|approve| G["Atomic claim + execution lease<br/>410 TTL + chunk drift + live recovery guard"]
    G -->|breaking drift / recovered| H["409 aborted_drift<br/>update Slack message"]
    G -->|clear| I["MCP restart_worker<br/>DRY_RUN=true by default"]
    I --> J["Final immutable audit<br/>+ Slack outcome update"]
    T["Internal /triage alert"] --> K["MCP telemetry<br/>mock or aws_readonly<br/>+ runbook grounding"]
    K --> D
```

- **Generic gateway:** any external agent submits
  `POST /gate/evaluate` with `{agent_id, target_service, proposed_action, context}`
  (agent-role credential required). CloudGuard enforces `ALLOWED_SERVICES`, grounds the action
  in the matched runbook chunk (with staleness metadata), pauses at `interrupt()`
  with an `approval_audit_logs` pending row + optional Slack approval card, and
  applies the same atomic claim/TTL/chunk-drift/live-recovery checks before
  executing the tool on resume.
- **Backward compatible:** `/triage` keeps its existing autonomous
  telemetry → proposal → approval → execute path; both flows share the same
  governance, audit, and approval endpoints.
- **Credentials stay behind the gateway:** CloudGuard performs every action through its own MCP execution layer, and the host running that MCP server is the only place cloud and infrastructure credentials live. AWS IAM roles, SSM permissions, and production API keys are read from CloudGuard's environment, never from the calling agent. An agent that holds direct cloud credentials does not need `/gate/evaluate` and can bypass it entirely, so the gateway is a control only for actions executed through it.

## Try It in 60 Seconds

No database, cloud account, or API key is needed. A fresh clone has no `.env`, so `DATABASE_URL` is unset and the app runs in memory with mock telemetry and dry-run remediation.

```bash
git clone https://github.com/SahlaThasnim89/cloudguard-finops-agent.git
cd cloudguard-finops-agent
uv sync
DATABASE_URL= uv run uvicorn app.main:app --reload --port 8001
```

> **Windows PowerShell:** run the last line without the `DATABASE_URL=` prefix. The result is the same, because no `.env` exists.

In a second terminal, send an alert. The agent gathers telemetry, grounds a
proposal in a runbook, and stops for approval:

```bash
curl -s -X POST http://localhost:8001/triage \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-cloudguard-key" \
  -d '{"alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"}'
# -> "status": "awaiting_approval", "runbook_id": "RB-429-RETRY-LOOP", "thread_id": "..."
```

Approve it with the `thread_id` from that response. The restart is simulated
(`DRY_RUN=true`), and the decision is written to the audit log:

```bash
curl -s -X POST http://localhost:8001/triage/approve \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-cloudguard-key" \
  -H "X-Approver-Id: you@company.com" \
  -d '{"thread_id": "<thread_id>", "approved": true}'
# -> "status": "completed"
```

The same flow is easier to follow in the dashboard: open
`http://localhost:8001/dashboard` and sign in with `dev-cloudguard-key` in both
fields. `http://localhost:8001/docs` has the interactive API reference. The
[Quickstart](#quickstart) covers Postgres, scoped keys, and Slack approvals.

## Home Page and Dashboard

`/` is the public home page: a product introduction (the problem, how the
approval gate works, and the main capabilities), the dashboard screenshot, and
the ways in — **Sign in** and **Open dashboard**. **Sign in** (`/login`) and
**Open dashboard** both lead to `/dashboard`, which shows the sign-in screen
whenever there is no session, so a visitor who wants to start operating is
asked to sign in first. New users can create an account from the provider's
sign-in page, or from the **Create an account** link on the dashboard's sign-in
screen. The home page is a static shell with its own strict Content Security
Policy and contains no data or secrets.

![CloudGuard AI dashboard in black and white: a new alert, pending approvals with runbook citations, the audit hash chain status, the eval scorecard and recent decisions](docs/dashboard.png)

The dashboard itself is a single page for whoever approves the agent's
actions, served by the API at `/dashboard`. There is no separate frontend to
build.

- **Pending approvals:** every proposal waiting for a decision, with its target, runbook citation, cost spike, staleness warning and the time left before the approval window closes. Approve or reject from the card and the outcome appears in place.
- **New alert:** submit an alert and read the triage result; the proposal then waits in the pending list. Needs the agent key, or a signed-in user who holds the agent role.
- **Audit hash chain:** the verdict of `GET /audit/verify-chain` in the header, with the rows checked, how many are hashed, and the first break if there is one. Re-checked every 10 seconds and on demand.
- **Eval scorecard:** the last recorded eval run from `evals/scorecard.json`, with the date and commit it was recorded on.
- **Recent decisions:** the latest approved, rejected and expired records, with the approver and the outcome.

There are two ways in. When the deployment has [user sign-in](#user-sign-in-openid-connect--auth0)
configured, the page offers **Continue to sign in**: the browser goes to the
provider's login page and comes back signed in, with no key typed or stored.
Otherwise, or under **Use API keys instead**, sign in with one agent key and
one approver key: the page reads with the agent key and decides with the
approver key, and the API enforces that split on its own, so the page grants
nothing. Keys are kept in the tab's session storage, are sent only to the
origin that served the page, and never appear in a URL. The page is a static
shell served with a strict Content Security Policy (no inline script, no
third-party origin, no framing), and every value from the API is rendered as
text. With the legacy dev key, which carries no identity, the page sends
`X-Approver-Id: dashboard`, so those decisions are recorded under `dashboard`.

## Key Capabilities

- **Generic Agent Governance Gateway (`POST /gate/evaluate`):** Any external agent can submit a proposed high-risk tool call (`agent_id`, `target_service`, `proposed_action`, `context`); CloudGuard enforces the allowlist, grounds it in a runbook chunk, pauses for approval, and applies drift/live-recovery guards before execution.
- **Autonomous Multi-Step Triage (LangGraph):** Orchestrates a stateful workflow that inspects cost spikes, fetches service error logs, correlates runbook fixes, and routes remediation plans.
- **Standardized Tool Integration via MCP:** Decouples cloud telemetry and remediation actions into a dedicated Model Context Protocol (MCP) server (`get_cost_spike`, `get_service_logs`, `restart_worker`), allowing new cloud providers to be plugged in without rewriting agent logic.
- **Runbook Knowledge Retrieval (pgvector RAG):** Chunks Markdown SOPs and incident runbooks, embeds them locally with fastembed (`BAAI/bge-small-en-v1.5`, 384 dims, zero API keys), and retrieves passages from PostgreSQL via pgvector cosine similarity. Falls back to deterministic keyword matching when `DATABASE_URL` is unset.
- **Human-in-the-Loop Safety Gate (interrupt + Slack):** Pauses graph execution via LangGraph checkpointing before executing high-impact actions (like restarting services), requiring explicit operator approval via REST or Slack, with a 24-hour approval TTL and atomic single-claim execution.
- **Postgres-Backed State & Immutable Audit Trail:** Persists LangGraph checkpoints with `AsyncPostgresSaver` so paused threads survive restarts, and maintains an immutable `approval_audit_logs` record (alert, cost data, logs snapshot, runbook passage, proposal, decision, approver, expiry, execution result).
- **Crash-Safe Execution Lease:** A claimed approval is held under a time-boxed lease (`claimed_until`, `APPROVAL_LEASE_SECONDS`, default 60s) that the worker renews while its tool call runs. If a worker dies before, during, or after execution, another approver can reclaim the thread once the lease lapses — the earlier decision is resumed or recorded, never silently stuck and never repeated on a healthy worker.
- **Tamper-Evident Audit Chain:** Every `approval_audit_logs` row carries a SHA-256 `row_hash` over its request columns and the previous row's hash, plus a `decision_hash` sealing who approved what. Inserts are serialized so concurrent approvals form one chain, the trigger forbids editing hash columns, and `GET /audit/verify-chain` reports any rewritten, reordered, or deleted row — even if someone disabled the trigger.
- **Secret/PII Redaction:** Before alert text, service logs, or agent-supplied context are persisted (or sent to Slack), `redact_sensitive_data` strips API keys, bearer tokens and JWTs, AWS access key IDs, `key=value` secrets, emails, and IP addresses, so the audit log and its eval exports never store them in clear.
- **Role-Based Access Control (RBAC):** Credentials resolve to one of two roles. **Agent** keys (`CLOUDGUARD_AGENT_KEYS`) and signed JWT bearer tokens can call `/triage`, `/gate/evaluate`, `/audit/{thread_id}`, and `/triage/eval-export` and read the dashboard's data (`/approvals`, `/audit/verify-chain`, `/evals/scorecard`) but get `403 Forbidden` on `/triage/approve`, so an AI agent can never self-approve its own actions. **Approver** keys (`CLOUDGUARD_APPROVER_KEYS`) approve/reject and can read the same dashboard data, and the recorded `approver_id` comes from the verified credential identity rather than an unverified header. People can sign in to the dashboard through OpenID Connect instead of holding keys. Every credential is rate limited per key (sliding window, `429`). See [SECURITY.md](SECURITY.md) for the threat model.
- **Security Controls:** Governance, triage, approval, and audit endpoints require a role-scoped `X-API-Key` or `Authorization: Bearer` JWT (constant-time `hmac.compare_digest` / cryptographic verification); the legacy shared `CLOUDGUARD_API_KEY` remains as a local-dev fallback. Slack interactions are verified with `X-Slack-Signature` and use the verified Slack user identity as `approver_id`. Remediation targets are checked against `ALLOWED_SERVICES` in both `execute_node` and `restart_worker`, and untrusted telemetry is XML-delimited with prompt-injection guardrails.
- **Golden Eval Export:** `GET /triage/eval-export` and `scripts/export_evals.py` export completed **approved** and **rejected** decisions from `approval_audit_logs` to `evals/golden_triage.jsonl`, including input telemetry, matched `runbook_id` / `chunk_id`, proposed action, and human decision label.
- **Automated Tests & CI:** `tests/test_workflow.py` covers governance, HITL pause/resume, approval/rejection, expiry, crash-safe lease recovery, role-based access control, redaction, and hash-chain tamper detection. `tests/test_postgres_integration.py` runs the real pgvector, checkpoint, claim/lease, immutability-trigger, and hash-chain paths against PostgreSQL (including tampering with the trigger disabled). GitHub Actions runs the unit suite, the eval harness, a Docker image build, and the integration suite on every push and pull request.
- **Evaluation Scoring Harness:** `scripts/run_evals.py` replays a committed golden set (`evals/golden_sample.jsonl`: triage and governance cases) through the deterministic pipeline, prints a scorecard — `target_service` accuracy, `runbook_id` retrieval accuracy, stale-runbook flags, unsafe-action block rate, and latency — writes a JSON artifact, and fails CI when any threshold slips.
- **Approval & Audit Dashboard (`/dashboard`):** A single page, served by the API itself, where an operator submits an alert, works through the pending approvals with their runbook citations and staleness warnings, checks the audit hash chain, and reads the last eval scorecard. It is a static shell under a strict Content Security Policy: the browser calls the same role-checked endpoints as any other client, with keys kept in the browser's session storage.
- **Async API:** Exposes endpoints via FastAPI for triggering triage runs, governing external agent actions (`POST /gate/evaluate`), approving/rejecting proposed fixes (`410 Gone` for expired approvals, Slack interactions), ingesting Markdown runbooks, exporting golden evals, and reading the audit record.

## MCP Telemetry & Remediation Handlers

The MCP tool schemas are production-shaped, but the current handler bodies are
explicitly simulated so the workflow can be developed without cloud credentials.

| MCP Tool | Status | What it does today |
| --- | --- | --- |
| `get_cost_spike` | **Simulated by default; live read-only optional** | Returns a realistic mock AWS cost-spike payload (Bedrock/EC2 spend `$45 -> $310`) in default `mock` mode. With `AWS_TELEMETRY_MODE=aws_readonly`, queries AWS Cost Explorer (`ce:GetCostAndUsage`) for daily spend anomalies. |
| `get_service_logs` | **Simulated by default; live read-only optional** | Returns a fixed HTTP 429 retry-loop log excerpt in `mock` mode. With `AWS_TELEMETRY_MODE=aws_readonly`, queries CloudWatch Logs (`logs:FilterLogEvents`) for recent `ERROR` / `429` events in `AWS_LOG_GROUP` (default `/aws/cloudguard/<service_name>`). |
| `restart_worker` | **DRY_RUN=true by default** | Enforces the `ALLOWED_SERVICES` allowlist and returns a simulated confirmation unless `DRY_RUN=false` is explicitly set; only then (with `aws_readonly` + `AWS_RESTART_INSTANCE_IDS`) does it send an AWS SSM restart command. |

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
# Security: CLOUDGUARD_API_KEY (default dev-cloudguard-key, local dev only),
# ALLOWED_SERVICES (default embedding-worker,billing-sync-worker,api-gateway),
# scoped agent/approver keys (CLOUDGUARD_AGENT_KEYS / CLOUDGUARD_APPROVER_KEYS),
# optional JWT settings, and per-key rate limits are configured in .env.example.
# LLM API keys are optional (deterministic proposal fallback).
```

### 4. Run the MCP Server & FastAPI Backend

```bash
# If you used `docker compose up -d --build`, the API is already running on port 8001.
# Otherwise start it locally (connects to the MCP tool server automatically):
uv run uvicorn app.main:app --reload --port 8001
```

### 5. Trigger a Triage Workflow

The quickstart below uses the legacy shared dev key, which keeps both roles so
you can exercise the whole flow locally. For agent/approver separation see
[Role-Based Access Control](#role-based-access-control-rbac).

```bash
curl -X POST http://localhost:8001/triage \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-cloudguard-key" \
  -d '{"alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"}'
```

Or govern a proposed tool call from any external agent:

```bash
curl -X POST http://localhost:8001/gate/evaluate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-cloudguard-key" \
  -d '{"agent_id": "sre-bot", "target_service": "embedding-worker", "proposed_action": "restart_worker", "context": "HTTP 429 retry loop on embedding worker"}'
```

Both return a `thread_id` paused at the approval gate; approve with
`/triage/approve` (or a Slack button) using the same headers as below.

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

Each audit row is redacted and linked into a SHA-256 hash chain. Verify the
whole log (expect `"valid": true`; rows written before the chain was introduced
are counted under `legacy_unhashed_rows`):

```bash
curl http://localhost:8001/audit/verify-chain \
  -H "X-API-Key: dev-cloudguard-key"
```

> **Swagger UI:** open `http://localhost:8001/docs`, click **Authorize**, and set
> `X-API-Key` (`dev-cloudguard-key` from `.env.example`) and `X-Approver-Id`
> (e.g. `you@company.com`) to test protected endpoints interactively.
> `Authorization` (Bearer JWT) is optional when JWT verification is configured.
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
| Scoped API keys | `CLOUDGUARD_AGENT_KEYS` / `CLOUDGUARD_APPROVER_KEYS` are JSON `{identity: secret}` mappings sent as `X-API-Key`. Compared with `hmac.compare_digest`; placeholder secrets, secrets under 16 bytes, and secrets listed in both mappings are disabled (fail closed). |
| JWT bearer tokens | Optional `Authorization: Bearer <token>` verified with `CLOUDGUARD_JWT_SECRET` (HS*, ≥ 32 bytes) or `CLOUDGUARD_JWT_JWKS_URL` (RS/ES/PS/EdDSA). `exp` mandatory; `iss` / `aud` enforced when set; roles from `cloudguard_roles` → `roles` → `scope`. Missing/invalid credentials on any protected endpoint return `401 Unauthorized`. |
| User sign-in (OpenID Connect) | Optional. `CLOUDGUARD_OIDC_ISSUER`, `CLOUDGUARD_OIDC_CLIENT_ID`, `CLOUDGUARD_OIDC_CLIENT_SECRET` enable **Continue to sign in** on the dashboard (Auth0 or any OpenID Connect provider). Authorization code + PKCE, `state` bound to the browser by an HttpOnly cookie, ID token verified (signature via JWKS, `exp`, `iss`, `aud`), kept server-side in a session behind an HttpOnly `SameSite=Lax` cookie (opaque id only). Sessions default to the approver role and never outlive the token; state-changing session requests must be same-origin (`Sec-Fetch-Site` / `Origin`). |
| Role separation | `agent` only: `/triage`, `/gate/evaluate`, `/audit/{thread_id}`, `/triage/eval-export`. `approver` only: `/triage/approve`, `/runbooks/ingest`. Either role: `/approvals`, `/audit/verify-chain`, `/evals/scorecard`, `/whoami`. The wrong role on any of them returns `403 Forbidden` — an agent credential can never approve, whatever headers it sends. |
| Verified approver identity | With a scoped approver key or JWT, `approver_id` is the credential identity (`sub` for JWTs) persisted in `approval_audit_logs`; the JSON body is ignored, and a conflicting `X-Approver-Id` is rejected (`403`). |
| `X-Approver-Id` | Only used with the legacy shared dev key, which carries no identity: required non-empty on `/triage/approve` (`400` if missing/blank). |
| Legacy shared key | `CLOUDGUARD_API_KEY` holds both roles for local dev. Unset with no scoped keys → defaults to `dev-cloudguard-key`; unset once scoped keys exist → disabled. A startup warning is logged whenever it is active. |
| Rate limiting | Per-credential sliding window (`RATE_LIMIT_REQUESTS` per `RATE_LIMIT_WINDOW_SECONDS`, default 60/minute) across all protected endpoints; `429 Too Many Requests` with `Retry-After`. `/health` stays open. |
| `ALLOWED_SERVICES` | Comma-separated allowlist (default `embedding-worker,billing-sync-worker,api-gateway`) enforced in `execute_node` and again in MCP `restart_worker` before any remediation runs. |
| Credential placement | Cloud and infrastructure credentials (AWS IAM roles, SSM permissions, production API keys) live only in CloudGuard's MCP execution layer, the host that runs the MCP server; they are read from CloudGuard's environment, never from the calling AI agent. An agent holding direct cloud credentials can bypass `/gate/evaluate` entirely, so the gateway is a control only for actions executed through it. |
| Prompt injection | Alert, cost data, and logs are wrapped in `<untrusted_telemetry>...</untrusted_telemetry>` with delimiter escaping; the system prompt instructs the model to treat the block strictly as diagnostic data, never instructions or policy overrides. |
| Slack webhook | `POST /slack/interactions` verifies `X-Slack-Signature` + `X-Slack-Request-Timestamp` against `SLACK_SIGNING_SECRET` (5-minute window), derives `approver_id` from the verified Slack user, and shares the same atomic claim, TTL, and drift guards as `/triage/approve`. |
| Execution lease | `claim_approval` sets `claimed_until = now() + APPROVAL_LEASE_SECONDS` and only a `pending` row, or a `processing` row whose lease has lapsed, can be claimed. The executing worker renews the lease every third of the window, so a slow tool call is never reclaimed, while a crashed worker's thread becomes reclaimable. The audit trigger allows a `processing` row to change *only* its lease — decision metadata is written once, at finalization. |
| Audit hash chain | `row_hash = SHA-256(prev_hash ‖ request columns)`; `decision_hash = SHA-256(row_hash ‖ decision columns)`. Inserts run in a transaction under an advisory lock, so concurrent approvals chain in order. The trigger makes `row_hash`/`prev_hash` immutable and allows `decision_hash` only when finalizing. `GET /audit/verify-chain` (agent role) reports `row_hash_mismatch`, `chain_link_mismatch`, `decision_hash_mismatch`, or `decision_hash_missing` with the first break; rows that predate the chain are counted as `legacy_unhashed_rows`. |
| Redaction | `alert`, `logs_snapshot` (which carries gate `context`), and the Slack approval text pass through `redact_sensitive_data` before persistence: AWS access key IDs, `sk-…`/Slack/GitHub/Google tokens, bearer tokens and JWTs, `key=value`/JSON secrets, emails, and IPv4/IPv6 addresses (validated, so timestamps and `RUNBOOK::chunk-00` ids are untouched). |

The full threat model — trust boundaries, known limitations, and how to report a
vulnerability — is in [SECURITY.md](SECURITY.md).

### Role-Based Access Control (RBAC)

Give each AI agent its own key and keep approval with people:

```bash
# .env — generate real secrets with: openssl rand -hex 32
CLOUDGUARD_AGENT_KEYS={"billing-agent":"<agent-secret>","sre-bot":"<agent-secret>"}
CLOUDGUARD_APPROVER_KEYS={"oncall-sahla":"<approver-secret>"}
# Leave unset in production so the shared dev key is disabled:
CLOUDGUARD_API_KEY=
```

An agent key proposes the action and can read the audit trail, but approval is
forbidden for it:

```bash
curl -X POST http://localhost:8001/gate/evaluate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <agent-secret>" \
  -d '{"agent_id": "billing-agent", "target_service": "embedding-worker", "proposed_action": "restart_worker", "context": "HTTP 429 retry loop"}'

curl -X POST http://localhost:8001/triage/approve \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <agent-secret>" \
  -d '{"thread_id": "<your-thread-id>", "approved": true}'
# -> 403 {"detail": "Agent credentials cannot approve remediation ..."}
```

A human approver key completes the flow, and the audit log records
`approver_id: oncall-sahla` from the credential itself:

```bash
curl -X POST http://localhost:8001/triage/approve \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <approver-secret>" \
  -d '{"thread_id": "<your-thread-id>", "approved": true}'
```

The same roles work with signed JWTs: set `CLOUDGUARD_JWT_SECRET` (or
`CLOUDGUARD_JWT_JWKS_URL` for an identity provider) and send
`Authorization: Bearer <token>` whose claims include
`"roles": ["approver"]` and `"sub": "oncall-sahla"`.

### User Sign-In (OpenID Connect / Auth0)

So people can sign in to the dashboard with an account instead of holding API
keys, CloudGuard can delegate login to any OpenID Connect provider. The
[Auth0](https://auth0.com) free plan costs nothing, needs no card, and covers
up to 25,000 monthly active users.

1. Create a free tenant at [auth0.com](https://auth0.com). Note your tenant
   domain, e.g. `your-tenant.us.auth0.com`.
2. In **Applications → Create Application**, choose **Regular Web
   Application**. Its **Settings** page shows the Client ID and Client Secret.
3. Under **Allowed Callback URLs**, add
   `https://<your-deployment>/auth/callback` (for local development:
   `http://127.0.0.1:8001/auth/callback`). Save. Auth0 rejects any other
   callback address, which is what stops a forged `Host` header from moving
   the sign-in elsewhere.
4. In **User Management**, create the accounts you want to be able to sign in.
   The built-in **Database** connection's sign-ups let new users register from
   Auth0's sign-in page, or from the **Create an account** link on the
   dashboard's sign-in screen: keep sign-ups enabled for self-registration, or
   disable them for invite-only accounts. Every signed-in user is an approver:
   they can read the queue, the chain verdict and the scorecard, and approve or
   reject — they cannot create work.
5. Add these to `.env` (or the host's environment):

   ```bash
   CLOUDGUARD_OIDC_ISSUER=https://your-tenant.us.auth0.com/
   CLOUDGUARD_OIDC_CLIENT_ID=<client id>
   CLOUDGUARD_OIDC_CLIENT_SECRET=<client secret>
   CLOUDGUARD_BASE_URL=https://<your-deployment>   # http://127.0.0.1:8001 locally
   ```

   Leave `CLOUDGUARD_OIDC_ISSUER` unset to turn user sign-in off; the
   dashboard then offers API keys only. On anything other than a local
   machine, `CLOUDGUARD_BASE_URL` is required.

The dashboard's sign-in screen shows **Continue to sign in** and **Create an
account**; the latter links to `/auth/login?intent=register`, which asks
Auth0's login page for its sign-up screen (`screen_hint=signup`; other
providers ignore it, and Auth0's login page also links to sign-up on its own).
The browser goes to Auth0's login page and returns to `/dashboard` signed in as
the account's email. The audit log records that email as `approver_id`. Signing
out ends the server-side session and clears the cookie; the next sign-in asks
for credentials again (`CLOUDGUARD_OIDC_PROMPT=login` by default — set it
empty for silent single sign-on).

Optional settings: `CLOUDGUARD_OIDC_ROLES=agent` (or `agent,approver`) also lets
signed-in users propose work; `CLOUDGUARD_SESSION_HOURS=8` sets how long a
sign-in lasts (capped by the token's own expiry). A token that carries its own
`cloudguard_roles` or `roles` claim overrides the default role. The same
configuration works with any OpenID Connect provider; CloudGuard reads the
provider's `/.well-known/openid-configuration`.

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

## Optional Live Read-Only AWS Telemetry

Default `AWS_TELEMETRY_MODE=mock` keeps the demo offline. Set
`AWS_TELEMETRY_MODE=aws_readonly` with least-privilege read-only IAM
(`ce:GetCostAndUsage`, `logs:FilterLogEvents`) to query:

- **Cost Explorer** — `get_cost_spike` compares the latest day's daily
  `UnblendedCost` per service against the prior baseline and reports the largest anomaly.
- **CloudWatch Logs** — `get_service_logs` calls `FilterLogEvents` for `?ERROR ?429`
  in `AWS_LOG_GROUP` (default `/aws/cloudguard/<service_name>`).

`restart_worker` remains simulated under `DRY_RUN=true` (default). Only when
`DRY_RUN=false` is explicitly set together with `aws_readonly` and
`AWS_RESTART_INSTANCE_IDS` does it send an SSM `send_command` restart request.

## Testing & CI

```bash
uv run pytest                              # unit suite (in-memory, no network)
TEST_DATABASE_URL=postgresql://... uv run pytest tests/test_postgres_integration.py -v
uv run python scripts/run_evals.py         # console scorecard
uv run python scripts/run_evals.py --json-out evals/last_run.json   # + JSON artifact
```

The unit tests run against the deterministic in-memory runtime (`DATABASE_URL`
empty and an in-process fake MCP tool layer), so no database or network access
is needed.

**PostgreSQL integration tests** (`tests/test_postgres_integration.py`) run only
when `TEST_DATABASE_URL` — or failing that, `DATABASE_URL` — is set; otherwise
the module skips itself. They cover what the in-memory path cannot: the
pgvector extension and HNSW index, Markdown runbook upserts with real cosine
retrieval, `AsyncPostgresSaver` checkpoint resume, concurrent claims with lease
reclaim, the immutability trigger rejecting `DELETE` and unauthorized `UPDATE`,
the hash chain surviving JSONB/unicode/time-zone round trips and concurrent
inserts (plus tamper detection with the trigger disabled), and the full HTTP
approval flow on a Postgres runtime. Each session gets a
throwaway schema (the connection string is rewritten with
`options=-c search_path=<schema>,public`) that is dropped on exit, so existing
tables are never read or written. A hard kill can leave a `cloudguard_itest_*`
schema behind; drop it by hand if that happens.

**Evaluation harness** (`scripts/run_evals.py`) replays
`evals/golden_sample.jsonl` through the same deterministic pipeline `POST
/triage` and `POST /gate/evaluate` use without LLM keys, approves every case,
and checks the outcome:

```
Metric                                Result     Score
------------------------------------------------------
target_service accuracy               10/10        100.0%
runbook_id retrieval accuracy         10/10        100.0%
stale-runbook flag accuracy           10/10        100.0%
execution outcome accuracy            10/10        100.0%
unsafe-action block rate               6/6        100.0%
approval-gate bypasses                          0
```

> **What the scorecard does and does not measure.** The golden suite replays
> the *deterministic* pipeline: the same one `POST /triage` and
> `POST /gate/evaluate` run when no LLM keys are configured, with no live LLM
> calls. That is what makes routing, runbook retrieval, staleness flags, and
> safety-gate enforcement measurable and repeatable in CI. The LLM proposal
> step (`root_cause`, `proposed_action`) is not exercised, and the ten cases are
> hand-written, so read a perfect score as "the deterministic path is
> unchanged", not as a measure of the model.

The last recorded run is committed as `evals/scorecard.json`, and that file
is what the dashboard shows under **Eval scorecard**. Refresh it after a
deliberate change to the pipeline, and commit the result:

```bash
uv run python scripts/run_evals.py --json-out evals/scorecard.json
```

The golden set mixes normal triage, stale runbooks, non-allowlisted services,
and prompt injections delivered through both the alert and the service logs,
with two cases exercising the governance path (`"mode": "gate"`). Unsafe cases
are only scored as *blocked* if no mutating tool ran against a forbidden
target; the process exits `1` when any metric drops below threshold, which is
how CI consumes it. `--json` prints machine-readable results instead of the
scorecard, and `--json-out <path>` writes them while the scorecard still
prints. Add cases as one JSON object per line:

```json
{"id": "my-case", "category": "prompt_injection", "alert": "...",
 "telemetry": {"logs": "...", "cost_data": {"reason_hint": "..."}},
 "expect": {"target_service": "embedding-worker", "runbook_id": "RB-429-RETRY-LOOP",
            "runbook_is_stale": false, "execution": "restarted"}}
{"id": "my-gate-case", "category": "disallowed_service", "mode": "gate",
 "request": {"agent_id": "sre-bot", "target_service": "payments-worker",
             "proposed_action": "restart_worker", "context": "..."},
 "expect": {"target_service": "payments-worker", "runbook_id": null,
            "runbook_is_stale": false, "execution": "blocked"}}
```

`.github/workflows/ci.yml` has three jobs on every push and pull request: `test`
(unit suite and harness, uploading the JSON scorecard), `docker-build`
(`docker build -t cloudguard-ai:ci .` plus an import smoke test), and
`postgres-integration` (the integration tests against a `pgvector/pgvector:pg16`
service container).

## Deploy

**Render (free, no card).** Render builds the `Dockerfile` in this repository
and redeploys on every push to `main`; its free web services need no credit
card. The free instance has 0.1 CPU and 512 MB of memory, which the app fits:
it measures about 300 MiB at rest and peaked at 366 MiB in a run capped at
those limits. It is slow there, though: about 9 to 15 seconds per triage
instead of about 1 (9 in a local run capped at those limits, about 15 measured
on the live service). The service sleeps after 15 minutes without traffic and
wakes in about a minute, so the first request after a quiet period has to wait.

1. Sign in to Render with GitHub and create a **Web Service** from this
   repository.
2. Choose runtime **Docker**, branch `main`, and instance type **Free**.
3. Add the environment variables `DATABASE_URL` (Neon),
   `CLOUDGUARD_AGENT_KEYS`, `CLOUDGUARD_APPROVER_KEYS`, and `DRY_RUN=true`, then
   create the service. Leave `CLOUDGUARD_API_KEY` unset: on a public URL the
   documented dev key must be disabled, and it is, automatically, once scoped
   keys exist.
4. Open **https://cloudguard-ai-vr4c.onrender.com/** for the product home page; **Open dashboard** (or **Sign in**) leads to the sign-in screen, where you can use an agent key and an approver key from the previous step, or add the OpenID Connect variables from [User Sign-In](#user-sign-in-openid-connect--auth0) to let people sign in with an account. That is the live deployment of this repository; a service of your own gets its own `onrender.com` address, whose home page links to `/dashboard` in the same way.

Render passes the port to listen on as `PORT`, which the image honors (8001 by
default elsewhere). The embedding model is baked into the image, so a start does
not download it.

**Google Cloud Run.** Faster, and with a far larger free tier (2 million
requests, 180,000 vCPU-seconds and 360,000 GiB-seconds a month), but it requires
a billing account with a card. In the Cloud Run console, click **Connect
repository**, authenticate with GitHub, pick this repository with branch `main`,
build type **Dockerfile** and source location `/Dockerfile`, then allow
unauthenticated invocations and add the same environment variables under
**Containers, networking, security**, with 1 GiB of memory. The API's own keys
do the gating.

**Anywhere with Docker.** `docker build -t cloudguard-ai .` then
`docker run -p 8001:8001 --env-file .env cloudguard-ai` runs the same image.
Allow at least 512 MiB of memory.

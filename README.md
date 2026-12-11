# CloudGuard AI — Autonomous FinOps & Cloud Incident Triage Agent

CloudGuard AI is a production-oriented agentic backend that detects cloud cost anomalies and service errors, diagnoses root causes across logs and engineering runbooks, and executes remediation actions behind a Human-in-the-Loop (HITL) approval gate.

Built with LangGraph, LangChain, Model Context Protocol (MCP), FastAPI, and PostgreSQL (pgvector).

## Why I Built This

In cloud-native environments, sudden billing spikes (e.g., runaway retry loops or oversized workloads) and production incidents require engineers to manually correlate billing metrics, error logs, and past incident runbooks before taking action. CloudGuard AI automates the investigation and root-cause analysis while enforcing strict safety guardrails so no infrastructure change runs without human sign-off.

## Key Capabilities

- **Autonomous Multi-Step Triage (LangGraph):** Orchestrates a stateful workflow that inspects cost spikes, fetches service error logs, correlates runbook fixes, and routes remediation plans.
- **Standardized Tool Integration via MCP:** Decouples cloud telemetry and remediation actions into a dedicated Model Context Protocol (MCP) server (`get_cost_spike`, `get_service_logs`, `restart_worker`), allowing new cloud providers to be plugged in without rewriting agent logic.
- **Runbook Knowledge Retrieval (Hybrid RAG):** Indexes past incident post-mortems and runbooks in PostgreSQL (pgvector) to ground remediation steps in documented engineering standards.
- **Human-in-the-Loop Safety Gate (interrupt):** Pauses graph execution via LangGraph checkpointing before executing high-impact actions (like restarting services), requiring explicit user approval via API.
- **Async API & Streaming:** Exposes endpoints via FastAPI for triggering triage runs, inspecting agent state, and approving/rejecting proposed fixes.

## Tech Stack

- **Orchestration & LLM Layer:** LangGraph, LangChain, Anthropic / OpenAI / AWS Bedrock
- **Tool Protocol:** Model Context Protocol (`mcp`, `langchain-mcp-adapters`)
- **Backend API:** Python 3.12, FastAPI, Pydantic, AsyncIO
- **Storage & RAG:** PostgreSQL, pgvector, LangGraph Checkpointer

## Quickstart

### 1. Clone & Install

```bash
git clone https://github.com/SahlaThasnim89/cloudguard-finops-agent.git
cd cloudguard-finops-agent
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Environment

```bash
cp .env.example .env
# Add your LLM API key (ANTHROPIC_API_KEY / OPENAI_API_KEY) and DATABASE_URL
```

### 3. Run the MCP Server & FastAPI Backend

```bash
# Start the FastAPI service (connects to the MCP tool server automatically)
uvicorn app.main:app --reload --port 8000
```

### 4. Trigger a Triage Workflow

```bash
curl -X POST http://localhost:8000/triage \
  -H "Content-Type: application/json" \
  -d '{"alert": "Daily AWS Bedrock/EC2 spend jumped from $45 to $310"}'
```

Inspect the returned `thread_id` and proposed fix, then resume execution:

```bash
curl -X POST http://localhost:8000/triage/approve \
  -H "Content-Type: application/json" \
  -d '{"thread_id": "<your-thread-id>", "approved": true}'
```

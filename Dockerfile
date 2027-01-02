# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Bake the embedding model into the image so a cold start never has to
# download it. Keep the model name in sync with EMBEDDING_MODEL_NAME in app/db.py.
ARG EMBEDDING_MODEL=BAAI/bge-small-en-v1.5
ENV FASTEMBED_CACHE_PATH=/app/.cache/fastembed
RUN .venv/bin/python -c "from fastembed import TextEmbedding; TextEmbedding(model_name='${EMBEDDING_MODEL}')"

COPY app ./app
COPY scripts ./scripts
COPY runbooks ./runbooks
# The recorded eval scorecard shown on the dashboard (the rest of evals/ is excluded).
COPY evals/scorecard.json ./evals/scorecard.json

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    FASTEMBED_CACHE_PATH=/app/.cache/fastembed \
    HOME=/home/appuser

WORKDIR /app

# Run as a non-root user with a real home directory, so that library caches
# resolving "~" through the passwd entry stay writable on every platform.
RUN useradd --create-home --uid 1000 appuser

COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --from=builder --chown=appuser:appuser /app/app /app/app
COPY --from=builder --chown=appuser:appuser /app/scripts /app/scripts
COPY --from=builder --chown=appuser:appuser /app/runbooks /app/runbooks
COPY --from=builder --chown=appuser:appuser /app/evals /app/evals
COPY --from=builder --chown=appuser:appuser /app/.cache /app/.cache

USER appuser

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8001') + '/health', timeout=3)"

# Hosts such as Render and Cloud Run inject PORT (10000 and 8080 by default
# there); anything else gets 8001. `exec` keeps uvicorn as PID 1 so it receives
# SIGTERM on shutdown.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8001}"]

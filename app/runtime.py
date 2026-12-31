"""Application runtime wiring for PostgreSQL or deterministic in-memory mode."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver

from app.agent import build_graph
from app.config import get_database_url, load_env
from app.db import Database, InMemoryApprovalAudit
from app.runbooks import InMemoryRunbooks

logger = logging.getLogger(__name__)


@dataclass
class Runtime:
    """Resources shared across HTTP requests."""

    graph: Any
    audit: Any
    backend: str
    runbooks: Any = None
    database: Database | None = None

    async def aclose(self) -> None:
        if self.database is not None:
            await self.database.close()


async def create_runtime() -> Runtime:
    """Use PostgreSQL when DATABASE_URL is set, otherwise in-memory fallbacks."""
    load_env()
    database_url = get_database_url()
    if database_url is None:
        logger.info("DATABASE_URL not set; using InMemorySaver and keyword runbook fallback.")
        runbooks = InMemoryRunbooks()
        audit = InMemoryApprovalAudit()
        return Runtime(
            graph=build_graph(
                checkpointer=InMemorySaver(),
                runbooks=runbooks,
                audit=audit,
            ),
            audit=audit,
            backend="memory",
            runbooks=runbooks,
        )

    database = await Database.connect(database_url)
    logger.info("Runtime backend: postgres")
    return Runtime(
        graph=build_graph(
            checkpointer=database.checkpointer,
            runbooks=database,
            audit=database,
        ),
        audit=database,
        backend="postgres",
        runbooks=database,
        database=database,
    )

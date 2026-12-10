from __future__ import annotations

import contextvars
from abc import ABC, abstractmethod

import httpx

from lupe.models import IOC, EnrichmentResult, IOCType

# Per-task sink a plugin may write to when the provider explicitly rejects the
# query (invalid key, no credits, plan limit) while still answering HTTP 200.
# Returning None alone would make that indistinguishable from "no data".
_plugin_failure_sink: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "lupe_plugin_failure_sink", default=None
)


def report_plugin_failure(reason: str) -> None:
    """Record a source-level rejection for the current enrichment attempt."""
    sink = _plugin_failure_sink.get()
    if sink is not None:
        sink.append(reason)


class EnrichmentPlugin(ABC):
    """Abstract base class for all IOC enrichment plugins."""

    name: str
    supported_ioc_types: set[IOCType]
    requires_api_key: bool = False

    @abstractmethod
    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Enrich an IOC. Return None if no useful data found."""
        ...

    def supports(self, ioc_type: IOCType) -> bool:
        """Return True if this plugin handles the given IOC type."""
        return ioc_type in self.supported_ioc_types

"""Abstract base class for LLM providers."""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from lupe.config import Settings

logger = logging.getLogger(__name__)

# HTTP status codes worth one automatic retry (server overload / rate limit).
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
# Pause between the original attempt and the single retry.
RETRY_SLEEP_SECONDS = 1.5

_ERROR_DETAIL_LIMIT = 200


def response_error_detail(response: httpx.Response) -> str:
    """Return a short human-readable HTTP failure reason.

    Format: ``HTTP <status>: <provider message>``, truncated to ~200 chars.
    Built from the response body only, so it never contains the API key.
    """
    try:
        body = response.json()
    except ValueError:
        message = response.text[:_ERROR_DETAIL_LIMIT]
    else:
        if isinstance(body, dict):
            error = body.get("error")
            if isinstance(error, dict):
                message = str(error.get("message") or error)
            elif error is not None:
                message = str(error)
            else:
                message = str(body)
        else:
            message = str(body)
    return f"HTTP {response.status_code}: {message[:_ERROR_DETAIL_LIMIT]}"


def request_error_detail(exc: httpx.RequestError) -> str:
    """Return a short human-readable transport failure reason."""
    return f"{type(exc).__name__}: {exc}"[:_ERROR_DETAIL_LIMIT]


@dataclass(frozen=True)
class ModelInfo:
    """Metadata about an LLM model."""

    name: str
    size: str | None = None
    family: str | None = None


class LLMProvider(ABC):
    """Abstract base for all LLM providers.

    Every provider must implement generate(), stream(), validate_key(),
    and list_models().  Providers are instantiated via the registry factory
    which passes the application Settings to the constructor.
    """

    name: str
    requires_api_key: bool = True

    # Short human-readable reason for the most recent generate() failure
    # (HTTP status + provider message, or the request exception).  Set on
    # failure, reset to None at the start of every generate() call.
    last_error: str | None = None

    def __init__(self, settings: Settings | None = None) -> None:  # pragma: no cover
        """Initialise the provider with application settings."""

    @abstractmethod
    async def generate(self, prompt: str, *, system: str | None = None) -> str:
        """Send a prompt and return the model's text response."""
        ...

    @abstractmethod
    async def stream(self, prompt: str, *, system: str | None = None) -> AsyncIterator[str]:
        """Send a prompt and yield tokens as they arrive."""
        ...
        # Make this an async generator for type-checkers
        yield ""  # pragma: no cover

    @abstractmethod
    async def validate_key(self) -> bool:
        """Return True if the configured API key appears valid."""
        ...

    @abstractmethod
    def list_models(self) -> list[ModelInfo]:
        """Return a list of models available from this provider."""
        ...


async def post_with_retry(
    provider: LLMProvider,
    send: Callable[[], Awaitable[httpx.Response]],
    max_attempts: int = 2,
) -> httpx.Response | None:
    """Send a request with one retry on transient HTTP/transport failures.

    Retries once after :data:`RETRY_SLEEP_SECONDS` when the attempt raises
    ``httpx.RequestError`` or returns a status in
    :data:`RETRYABLE_STATUS_CODES` (429/500/502/503/504).  On every failure
    the provider's ``last_error`` is set to a short human-readable detail;
    on success it is cleared.

    Args:
        provider: The LLMProvider whose ``last_error`` is maintained.
        send: Zero-arg awaitable factory that performs the HTTP POST and
            returns the response (or raises ``httpx.RequestError``).
        max_attempts: Total attempts (default 2 = original + one retry).

    Returns:
        The last received response, or ``None`` when every attempt raised.
    """
    response: httpx.Response | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            response = await send()
        except httpx.RequestError as exc:
            provider.last_error = request_error_detail(exc)
            logger.warning("LLM request failed (attempt %d): %s", attempt, provider.last_error)
        else:
            if response.status_code == 200:
                provider.last_error = None
                return response
            provider.last_error = response_error_detail(response)
            logger.warning(
                "LLM request failed (attempt %d): %s", attempt, provider.last_error
            )
            if response.status_code not in RETRYABLE_STATUS_CODES:
                return response
        if attempt < max_attempts:
            await asyncio.sleep(RETRY_SLEEP_SECONDS)
    return response

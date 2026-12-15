"""Tests for OpenRouter model configuration and provider error visibility.

The model used to be hardcoded, so a model id retired by OpenRouter (or a key
without access to it) produced an empty answer with no explanation.
"""

from __future__ import annotations

import logging

import httpx
import pytest
import respx

from lupe.config import Settings
from lupe.llm.openrouter import _DEFAULT_MODEL, OpenRouterProvider
from lupe.llm.registry import get_provider

_URL = "https://openrouter.ai/api/v1/chat/completions"

_OK = {"choices": [{"message": {"content": "analysis text"}}]}


class TestModelSelection:
    @respx.mock
    @pytest.mark.asyncio
    async def test_model_comes_from_settings(self):
        route = respx.post(_URL).mock(return_value=httpx.Response(200, json=_OK))
        settings = Settings(
            openrouter_api_key="sk-or-test",
            openrouter_model="deepseek/deepseek-chat",
        )

        result = await OpenRouterProvider(settings).generate("hi")

        assert result == "analysis text"
        assert b"deepseek/deepseek-chat" in route.calls.last.request.content

    @respx.mock
    @pytest.mark.asyncio
    async def test_default_model_used_when_unset(self):
        route = respx.post(_URL).mock(return_value=httpx.Response(200, json=_OK))
        settings = Settings(openrouter_api_key="sk-or-test")

        await OpenRouterProvider(settings).generate("hi")

        assert _DEFAULT_MODEL.encode() in route.calls.last.request.content


class TestErrorVisibility:
    """Capture records directly from the provider logger.

    The project configures library loggers with propagate=False, so caplog (which
    listens on the root logger) sees nothing. Attaching a handler to the
    provider's own logger keeps these assertions meaningful in the full suite.
    """

    @pytest.fixture
    def captured(self):
        messages: list[str] = []

        class _Collect(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                messages.append(record.getMessage())

        provider_logger = logging.getLogger("lupe.llm.openrouter")
        handler = _Collect()
        previous_level = provider_logger.level
        provider_logger.addHandler(handler)
        provider_logger.setLevel(logging.WARNING)
        try:
            yield messages
        finally:
            provider_logger.removeHandler(handler)
            provider_logger.setLevel(previous_level)

    @respx.mock
    @pytest.mark.asyncio
    async def test_non_200_returns_empty_and_is_logged(self, captured):
        respx.post(_URL).mock(
            return_value=httpx.Response(
                402,
                json={"error": {"message": "Insufficient credits", "code": 402}},
            )
        )
        settings = Settings(openrouter_api_key="sk-or-test")

        result = await OpenRouterProvider(settings).generate("hi")

        assert result == ""
        logged = " ".join(captured)
        assert "402" in logged
        assert "Insufficient credits" in logged

    @respx.mock
    @pytest.mark.asyncio
    async def test_unknown_model_error_is_logged(self, captured):
        respx.post(_URL).mock(
            return_value=httpx.Response(
                404,
                json={"error": {"message": "No endpoints found for model", "code": 404}},
            )
        )
        settings = Settings(
            openrouter_api_key="sk-or-test", openrouter_model="vendor/retired-model"
        )

        result = await OpenRouterProvider(settings).generate("hi")

        assert result == ""
        assert "No endpoints found for model" in " ".join(captured)

    @respx.mock
    @pytest.mark.asyncio
    async def test_api_key_never_appears_in_the_log(self, captured):
        secret = "sk-or-v1-SUPERSECRETKEYVALUE123456"
        respx.post(_URL).mock(return_value=httpx.Response(401, json={"error": "unauthorized"}))
        settings = Settings(openrouter_api_key=secret)

        await OpenRouterProvider(settings).generate("hi")

        logged = " ".join(captured)
        assert logged, "a 401 must produce a log record"
        assert secret not in logged


class TestRegistryWiring:
    def test_openrouter_is_registered(self):
        provider = get_provider("openrouter", Settings(openrouter_api_key="sk-or-test"))
        assert provider.name == "openrouter"

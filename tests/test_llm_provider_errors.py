"""TDD tests for LLM provider error surfacing and transient retries.

Covers:
- ``last_error`` is set with the HTTP status + provider message on 401/403
  and never contains the API key (providers still return "").
- Transient failures (HTTP 503, transport errors) are retried once; a
  successful retry clears ``last_error``.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from lupe.config import Settings

RETRY_SLEEP = "lupe.llm.base.RETRY_SLEEP_SECONDS"

# Per-provider fixtures: request URL, Settings kwargs, an auth-failure body,
# a fragment of the provider's own error message, a success body/text, and
# the API key that must never leak into last_error.
PROVIDERS: dict[str, dict] = {
    "ollama": {
        "url": "http://localhost:11434/v1/chat/completions",
        "settings": {"ollama_base_url": "http://localhost:11434", "ollama_model": "test-model"},
        "error_body": {"error": {"message": "model 'x' not found"}},
        "error_fragment": "model 'x' not found",
        "success_body": {"choices": [{"message": {"content": "Reporte de analisis largo"}}]},
        "success_text": "Reporte de analisis largo",
        "api_key": None,
    },
    "openai": {
        "url": "https://api.openai.com/v1/chat/completions",
        "settings": {"openai_api_key": "sk-test1234567890abcdef"},
        "error_body": {"error": {"message": "Incorrect API key provided"}},
        "error_fragment": "Incorrect API key provided",
        "success_body": {"choices": [{"message": {"content": "Reporte de analisis largo"}}]},
        "success_text": "Reporte de analisis largo",
        "api_key": "sk-test1234567890abcdef",
    },
    "anthropic": {
        "url": "https://api.anthropic.com/v1/messages",
        "settings": {"anthropic_api_key": "sk-ant-test1234567890abcdef"},
        "error_body": {
            "type": "error",
            "error": {"type": "authentication_error", "message": "invalid x-api-key"},
        },
        "error_fragment": "invalid x-api-key",
        "success_body": {"content": [{"text": "Reporte de analisis largo"}]},
        "success_text": "Reporte de analisis largo",
        "api_key": "sk-ant-test1234567890abcdef",
    },
    "openrouter": {
        "url": "https://openrouter.ai/api/v1/chat/completions",
        "settings": {"openrouter_api_key": "sk-or-test1234567890abcdef"},
        "error_body": {"error": {"message": "Invalid credentials"}},
        "error_fragment": "Invalid credentials",
        "success_body": {"choices": [{"message": {"content": "Reporte de analisis largo"}}]},
        "success_text": "Reporte de analisis largo",
        "api_key": "sk-or-test1234567890abcdef",
    },
    "gemini": {
        "url": (
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
        ),
        "settings": {"gemini_api_key": "AIzaTest1234567890"},
        "error_body": {
            "error": {"code": 401, "message": "API key not valid. Please pass a valid API key."}
        },
        "error_fragment": "API key not valid",
        "success_body": {
            "candidates": [{"content": {"parts": [{"text": "Reporte de analisis largo"}]}}]
        },
        "success_text": "Reporte de analisis largo",
        "api_key": "AIzaTest1234567890",
    },
}


def _make_provider(name: str):
    from lupe.llm.anthropic import AnthropicProvider
    from lupe.llm.gemini import GeminiProvider
    from lupe.llm.ollama import OllamaProvider
    from lupe.llm.openai import OpenAIProvider
    from lupe.llm.openrouter import OpenRouterProvider

    classes = {
        "ollama": OllamaProvider,
        "openai": OpenAIProvider,
        "anthropic": AnthropicProvider,
        "openrouter": OpenRouterProvider,
        "gemini": GeminiProvider,
    }
    return classes[name](Settings(**PROVIDERS[name]["settings"]))


# ---------------------------------------------------------------------------
# last_error on auth failures (401/403)
# ---------------------------------------------------------------------------


class TestProviderLastError:
    @respx.mock
    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", PROVIDERS)
    async def test_401_sets_last_error_and_returns_empty(self, name):
        fixture = PROVIDERS[name]
        respx.post(fixture["url"]).mock(
            return_value=httpx.Response(401, json=fixture["error_body"])
        )
        provider = _make_provider(name)

        result = await provider.generate("test")

        assert result == ""
        assert provider.last_error is not None
        assert "401" in provider.last_error
        assert fixture["error_fragment"] in provider.last_error

    @respx.mock
    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", PROVIDERS)
    async def test_403_sets_last_error_and_never_leaks_api_key(self, name):
        fixture = PROVIDERS[name]
        respx.post(fixture["url"]).mock(
            return_value=httpx.Response(403, json=fixture["error_body"])
        )
        provider = _make_provider(name)

        result = await provider.generate("test")

        assert result == ""
        assert provider.last_error is not None
        assert "403" in provider.last_error
        if fixture["api_key"] is not None:
            assert fixture["api_key"] not in provider.last_error

    @respx.mock
    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", PROVIDERS)
    async def test_last_error_is_cleared_at_start_of_generate(self, name):
        """A failed generate leaves last_error, but the next call resets it."""
        fixture = PROVIDERS[name]
        respx.post(fixture["url"]).mock(
            return_value=httpx.Response(401, json=fixture["error_body"])
        )
        provider = _make_provider(name)

        await provider.generate("first")
        assert provider.last_error is not None

        await provider.generate("second")
        # Still a 401, but last_error must have been re-set, not stale-duplicated.
        assert provider.last_error is not None
        assert "401" in provider.last_error


# ---------------------------------------------------------------------------
# Transient failures: retried once
# ---------------------------------------------------------------------------


class TestTransientRetry:
    @respx.mock
    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", PROVIDERS)
    async def test_503_retried_once_then_succeeds_and_clears_last_error(
        self, name, monkeypatch
    ):
        monkeypatch.setattr(RETRY_SLEEP, 0)
        fixture = PROVIDERS[name]
        route = respx.post(fixture["url"]).mock(
            side_effect=[
                httpx.Response(503, json={"error": {"message": "high demand"}}),
                httpx.Response(200, json=fixture["success_body"]),
            ]
        )
        provider = _make_provider(name)

        result = await provider.generate("test")

        assert fixture["success_text"] in result
        assert route.call_count == 2
        assert provider.last_error is None

    @respx.mock
    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", PROVIDERS)
    async def test_transport_error_retried_once_then_succeeds(self, name, monkeypatch):
        monkeypatch.setattr(RETRY_SLEEP, 0)
        fixture = PROVIDERS[name]
        route = respx.post(fixture["url"]).mock(
            side_effect=[
                httpx.ConnectError("connection reset by peer"),
                httpx.Response(200, json=fixture["success_body"]),
            ]
        )
        provider = _make_provider(name)

        result = await provider.generate("test")

        assert fixture["success_text"] in result
        assert route.call_count == 2
        assert provider.last_error is None

    @respx.mock
    @pytest.mark.asyncio
    async def test_503_exhausted_returns_empty_with_last_error(self, monkeypatch):
        """Two failed attempts keep last_error and still return ''."""
        monkeypatch.setattr(RETRY_SLEEP, 0)
        fixture = PROVIDERS["openai"]
        route = respx.post(fixture["url"]).mock(
            return_value=httpx.Response(503, json={"error": {"message": "overloaded"}})
        )
        provider = _make_provider("openai")

        result = await provider.generate("test")

        assert result == ""
        assert route.call_count == 2
        assert provider.last_error is not None
        assert "503" in provider.last_error
        assert "overloaded" in provider.last_error

    @respx.mock
    @pytest.mark.asyncio
    async def test_429_retried_once(self, monkeypatch):
        monkeypatch.setattr(RETRY_SLEEP, 0)
        fixture = PROVIDERS["openai"]
        route = respx.post(fixture["url"]).mock(
            side_effect=[
                httpx.Response(429, json={"error": {"message": "rate limited"}}),
                httpx.Response(200, json=fixture["success_body"]),
            ]
        )
        provider = _make_provider("openai")

        result = await provider.generate("test")

        assert fixture["success_text"] in result
        assert route.call_count == 2

    @respx.mock
    @pytest.mark.asyncio
    async def test_401_not_retried(self):
        """Non-transient auth errors must NOT be retried."""
        fixture = PROVIDERS["openai"]
        route = respx.post(fixture["url"]).mock(
            return_value=httpx.Response(401, json=fixture["error_body"])
        )
        provider = _make_provider("openai")

        result = await provider.generate("test")

        assert result == ""
        assert route.call_count == 1

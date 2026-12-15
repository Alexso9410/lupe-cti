"""Tests for the Spamhaus Intelligence API plugin.

Spamhaus issues a 24-hour JWT from a username/password login and asks clients to
request only one token per window, so caching is a correctness requirement, not
an optimisation.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from lupe.config import Settings
from lupe.enrichment import _build_plugins
from lupe.enrichment.spamhaus import SpamhausPlugin, clear_token_cache
from lupe.models import IOC, IOCType, Severity

_LOGIN = "https://api.spamhaus.org/api/v1/login"
_LOOKUP = "https://api.spamhaus.org/api/intel/v1/byobject/cidr/ALL/listed/history/1.2.3.4"

# valid_until far in the future: the listing is still active.
_LISTED = {
    "code": 200,
    "results": [
        {
            "dataset": "XBL",
            "botname": "testbot",
            "listed": 1700000000,
            "valid_until": 4102444800,
            "asn": "12345",
            "cc": "DE",
        }
    ],
}

# valid_until in the past: a historical listing only.
_EXPIRED = {
    "code": 200,
    "results": [
        {
            "dataset": "XBL",
            "listed": 1700000000,
            "valid_until": 1700003600,
            "asn": "12345",
            "cc": "DE",
        }
    ],
}


@pytest.fixture(autouse=True)
def _clean_cache():
    clear_token_cache()
    yield
    clear_token_cache()


def _plugin() -> SpamhausPlugin:
    return SpamhausPlugin(username="user@example.com", password="pw")


class TestAuthentication:
    @respx.mock
    @pytest.mark.asyncio
    async def test_logs_in_then_queries_with_bearer_token(self):
        login = respx.post(_LOGIN).mock(
            return_value=httpx.Response(
                200, json={"token": "jwt-token", "expires": "2030-01-01T00:00:00Z"}
            )
        )
        lookup = respx.get(_LOOKUP).mock(return_value=httpx.Response(200, json=_LISTED))

        async with httpx.AsyncClient() as client:
            result = await _plugin().enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client)

        assert result is not None
        assert result.severity == Severity.high
        assert "VIGENTE" in result.summary
        assert "testbot" in result.summary
        assert login.called
        assert lookup.calls.last.request.headers["Authorization"] == "Bearer jwt-token"

    @respx.mock
    @pytest.mark.asyncio
    async def test_expired_listing_is_medium_severity(self):
        respx.post(_LOGIN).mock(return_value=httpx.Response(200, json={"token": "t"}))
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/").mock(
            return_value=httpx.Response(200, json=_EXPIRED)
        )

        async with httpx.AsyncClient() as client:
            result = await _plugin().enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client)

        assert result is not None
        assert result.severity == Severity.medium
        assert "VIGENTE" not in result.summary

    @respx.mock
    @pytest.mark.asyncio
    async def test_token_is_cached_across_iocs(self):
        login = respx.post(_LOGIN).mock(
            return_value=httpx.Response(200, json={"token": "jwt-token"})
        )
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/v1/byobject/cidr/").mock(
            return_value=httpx.Response(200, json=_LISTED)
        )
        plugin = _plugin()

        async with httpx.AsyncClient() as client:
            for ip in ("1.2.3.4", "5.6.7.8", "9.9.9.9"):
                await plugin.enrich(IOC(type=IOCType.ipv4, value=ip), client)

        # One login only: Spamhaus blocks clients that keep re-authenticating.
        assert login.call_count == 1

    @respx.mock
    @pytest.mark.asyncio
    async def test_persisted_token_avoids_a_second_login(self):
        """A new process must reuse the 24h token instead of logging in again."""
        login = respx.post(_LOGIN).mock(
            return_value=httpx.Response(200, json={"token": "jwt-token"})
        )
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/").mock(
            return_value=httpx.Response(200, json=_LISTED)
        )

        async with httpx.AsyncClient() as client:
            await _plugin().enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client)
            assert login.call_count == 1

            # Simulate a fresh CLI run: the in-memory cache is gone, the file is not.
            clear_token_cache()
            await _plugin().enrich(IOC(type=IOCType.ipv4, value="5.6.7.8"), client)

        assert login.call_count == 1, "the persisted token should have been reused"

    @respx.mock
    @pytest.mark.asyncio
    async def test_preissued_token_skips_login(self):
        login = respx.post(_LOGIN).mock(return_value=httpx.Response(200, json={"token": "x"}))
        lookup = respx.get(_LOOKUP).mock(return_value=httpx.Response(200, json=_LISTED))
        plugin = SpamhausPlugin(api_key="pre-issued-token")

        async with httpx.AsyncClient() as client:
            await plugin.enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client)

        assert not login.called
        assert lookup.calls.last.request.headers["Authorization"] == "Bearer pre-issued-token"

    @respx.mock
    @pytest.mark.asyncio
    async def test_rejected_login_reports_a_failure_and_does_not_query(self):
        respx.post(_LOGIN).mock(return_value=httpx.Response(401, json={"error": "bad credentials"}))
        lookup = respx.get(url__startswith="https://api.spamhaus.org/api/").mock(
            return_value=httpx.Response(200, json=_LISTED)
        )

        async with httpx.AsyncClient() as client:
            assert await _plugin().enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client) is None

        assert not lookup.called

    @respx.mock
    @pytest.mark.asyncio
    async def test_login_without_token_is_reported(self):
        respx.post(_LOGIN).mock(return_value=httpx.Response(200, json={"ok": True}))

        async with httpx.AsyncClient() as client:
            assert await _plugin().enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client) is None


class TestLookup:
    @respx.mock
    @pytest.mark.asyncio
    async def test_expired_token_is_dropped_and_reported(self):
        from lupe.enrichment import spamhaus as module

        respx.post(_LOGIN).mock(return_value=httpx.Response(200, json={"token": "jwt-token"}))
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/").mock(
            return_value=httpx.Response(403, json={"error": "expired"})
        )
        plugin = _plugin()

        async with httpx.AsyncClient() as client:
            assert await plugin.enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client) is None

        # The dead token must not be reused.
        assert module._token_cache == {}

    @respx.mock
    @pytest.mark.asyncio
    async def test_not_listed_404_is_no_data(self):
        respx.post(_LOGIN).mock(return_value=httpx.Response(200, json={"token": "t"}))
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/").mock(
            return_value=httpx.Response(404)
        )

        async with httpx.AsyncClient() as client:
            assert await _plugin().enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client) is None

    @respx.mock
    @pytest.mark.asyncio
    async def test_non_json_success_body_is_reported(self):
        from lupe.enrichment.spamhaus import SpamhausPlugin as P

        plugin = P(api_key="token")
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/").mock(
            return_value=httpx.Response(200, text="<html>maintenance</html>")
        )

        async with httpx.AsyncClient() as client:
            assert await plugin.enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client) is None

    def test_domains_are_not_advertised(self):
        """Domain reputation needs a different endpoint; do not claim coverage."""
        assert IOCType.domain not in SpamhausPlugin.supported_ioc_types


class TestRegistration:
    def test_built_from_username_and_password(self):
        names = {
            p.name
            for p in _build_plugins(
                Settings(spamhaus_key=None, spamhaus_username="u", spamhaus_password="p")
            )
        }
        assert "spamhaus" in names

    def test_not_built_without_credentials(self):
        names = {
            p.name
            for p in _build_plugins(
                Settings(spamhaus_key=None, spamhaus_username=None, spamhaus_password=None)
            )
        }
        assert "spamhaus" not in names

    def test_not_built_with_username_only(self):
        names = {
            p.name
            for p in _build_plugins(
                Settings(spamhaus_key=None, spamhaus_username="u", spamhaus_password=None)
            )
        }
        assert "spamhaus" not in names

    @respx.mock
    @pytest.mark.asyncio
    async def test_password_is_sent_in_the_body_never_in_the_url(self):
        """A password in a query string would leak into logs and proxies."""
        login = respx.post(_LOGIN).mock(return_value=httpx.Response(200, json={"token": "t"}))
        respx.get(url__startswith="https://api.spamhaus.org/api/intel/").mock(
            return_value=httpx.Response(404)
        )
        plugin = SpamhausPlugin(username="u", password="SUPERSECRETPW")

        async with httpx.AsyncClient() as client:
            await plugin.enrich(IOC(type=IOCType.ipv4, value="1.2.3.4"), client)

        request = login.calls.last.request
        assert "SUPERSECRETPW" not in str(request.url)
        assert b"SUPERSECRETPW" in request.content

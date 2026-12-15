"""Tests for abuse.ch Auth-Key authentication.

abuse.ch requires an ``Auth-Key`` header on every API request since 30 June 2025.
Without it MalwareBazaar, ThreatFox and URLhaus answer ``401 Unauthorized``.
"""

import httpx
import respx

from lupe.config import Settings
from lupe.enrichment import _build_plugins
from lupe.enrichment.malwarebazaar import MalwareBazaarPlugin
from lupe.enrichment.threatfox import ThreatFoxPlugin
from lupe.enrichment.urlhaus import URLhausPlugin
from lupe.models import IOC, IOCType

KEY = "test-abusech-auth-key"
SHA256 = "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"

_ABUSECH_NAMES = {"malwarebazaar", "threatfox", "urlhaus"}


class TestAuthKeyHeaderSent:
    """Each plugin must send the configured key in the Auth-Key header."""

    @respx.mock
    async def test_malwarebazaar_sends_auth_key(self):
        route = respx.post("https://mb-api.abuse.ch/api/v1/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        plugin = MalwareBazaarPlugin(api_key=KEY)
        async with httpx.AsyncClient() as client:
            await plugin.enrich(IOC(type=IOCType.hash_sha256, value=SHA256), client)

        assert route.called
        request = route.calls.last.request
        assert request.headers["Auth-Key"] == KEY
        # Request shape must not change: form-encoded body preserved.
        assert "application/x-www-form-urlencoded" in request.headers["Content-Type"]

    @respx.mock
    async def test_threatfox_sends_auth_key(self):
        route = respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_result"})
        )
        plugin = ThreatFoxPlugin(api_key=KEY)
        async with httpx.AsyncClient() as client:
            await plugin.enrich(IOC(type=IOCType.hash_sha256, value=SHA256), client)

        assert route.called
        assert route.calls.last.request.headers["Auth-Key"] == KEY

    @respx.mock
    async def test_urlhaus_sends_auth_key(self):
        route = respx.post("https://urlhaus-api.abuse.ch/v1/payload/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        plugin = URLhausPlugin(api_key=KEY)
        async with httpx.AsyncClient() as client:
            await plugin.enrich(IOC(type=IOCType.hash_sha256, value=SHA256), client)

        assert route.called
        assert route.calls.last.request.headers["Auth-Key"] == KEY

    @respx.mock
    async def test_urlhaus_sends_auth_key_on_host_lookup(self):
        """The Auth-Key must be present on every endpoint, not only payload/."""
        route = respx.post("https://urlhaus-api.abuse.ch/v1/host/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        plugin = URLhausPlugin(api_key=KEY)
        async with httpx.AsyncClient() as client:
            await plugin.enrich(IOC(type=IOCType.domain, value="example.com"), client)

        assert route.called
        assert route.calls.last.request.headers["Auth-Key"] == KEY


class TestURLhausBodyEncoding:
    """URLhaus v1 expects form-encoded bodies.

    A JSON body is answered with 200 and an EMPTY body, which makes the plugin
    raise JSONDecodeError. ThreatFox is the opposite: it requires JSON.
    """

    @respx.mock
    async def test_payload_lookup_is_form_encoded(self):
        route = respx.post("https://urlhaus-api.abuse.ch/v1/payload/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        async with httpx.AsyncClient() as client:
            await URLhausPlugin(api_key=KEY).enrich(
                IOC(type=IOCType.hash_sha256, value=SHA256), client
            )

        request = route.calls.last.request
        assert "application/x-www-form-urlencoded" in request.headers["Content-Type"]
        assert b"sha256_hash=" in request.content

    @respx.mock
    async def test_host_lookup_is_form_encoded(self):
        route = respx.post("https://urlhaus-api.abuse.ch/v1/host/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        async with httpx.AsyncClient() as client:
            await URLhausPlugin(api_key=KEY).enrich(
                IOC(type=IOCType.domain, value="example.com"), client
            )

        request = route.calls.last.request
        assert "application/x-www-form-urlencoded" in request.headers["Content-Type"]
        assert b"host=" in request.content

    @respx.mock
    async def test_threatfox_still_sends_json(self):
        """ThreatFox rejects form data with query_status="no_json"."""
        route = respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_result"})
        )
        async with httpx.AsyncClient() as client:
            await ThreatFoxPlugin(api_key=KEY).enrich(
                IOC(type=IOCType.hash_sha256, value=SHA256), client
            )

        request = route.calls.last.request
        assert "application/json" in request.headers["Content-Type"]
        assert b"search_term" in request.content


class TestPluginsGatedOnKey:
    """Without a key the plugins must not be built at all (no silent 401)."""

    def test_plugins_absent_when_key_missing(self):
        names = {p.name for p in _build_plugins(Settings(abusech_key=None))}
        assert _ABUSECH_NAMES.isdisjoint(names)

    def test_plugins_absent_when_key_empty(self):
        names = {p.name for p in _build_plugins(Settings(abusech_key=""))}
        assert _ABUSECH_NAMES.isdisjoint(names)

    def test_plugins_present_when_key_configured(self):
        names = {p.name for p in _build_plugins(Settings(abusech_key=KEY))}
        assert _ABUSECH_NAMES.issubset(names)

    def test_plugins_require_api_key_flag(self):
        assert MalwareBazaarPlugin.requires_api_key is True
        assert ThreatFoxPlugin.requires_api_key is True
        assert URLhausPlugin.requires_api_key is True

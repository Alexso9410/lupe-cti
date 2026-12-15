"""Tests for the keyless / abuse.ch-keyed sources added after the endpoint audit.

Contracts were derived from live calls: YARAify needs the abuse.ch Auth-Key and a
JSON body; InternetDB and RDAP need no credentials and answer 404 for an
indicator they have no record of.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from lupe.config import Settings
from lupe.enrichment import _build_plugins
from lupe.enrichment.rdap import RDAPPlugin
from lupe.enrichment.shodan_internetdb import ShodanInternetDBPlugin
from lupe.enrichment.yaraify import YARAifyPlugin
from lupe.models import IOC, IOCType, Severity

KEY = "test-abusech-key"
SHA256 = "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"
_YARAIFY_URL = "https://yaraify-api.abuse.ch/api/v1/"

_YARAIFY_OK = {
    "query_status": "ok",
    "data": {
        "metadata": {
            "file_type_mime": "application/x-executable",
            "first_seen": "2026-12-10 13:25:05 UTC",
            "sightings": 5,
            "ssdeep": "3072:/oE2wrzaQQcyJbs2bh2",
        },
        "tasks": [{"task_id": "a"}, {"task_id": "b"}],
    },
}


class TestYARAify:
    @respx.mock
    @pytest.mark.asyncio
    async def test_hash_with_tasks_returns_high_severity(self):
        route = respx.post(_YARAIFY_URL).mock(return_value=httpx.Response(200, json=_YARAIFY_OK))
        async with httpx.AsyncClient() as client:
            result = await YARAifyPlugin(api_key=KEY).enrich(
                IOC(type=IOCType.hash_sha256, value=SHA256), client
            )

        assert result is not None
        assert result.severity == Severity.high
        assert "tareas YARA: 2" in result.summary
        assert "application/x-executable" in result.summary
        request = route.calls.last.request
        assert request.headers["Auth-Key"] == KEY
        assert SHA256.encode() in request.content

    @respx.mock
    @pytest.mark.asyncio
    async def test_unknown_hash_is_no_data(self):
        respx.post(_YARAIFY_URL).mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        async with httpx.AsyncClient() as client:
            result = await YARAifyPlugin(api_key=KEY).enrich(
                IOC(type=IOCType.hash_sha256, value=SHA256), client
            )

        assert result is None

    @respx.mock
    @pytest.mark.asyncio
    async def test_unauthorized_returns_none(self):
        respx.post(_YARAIFY_URL).mock(return_value=httpx.Response(401, text="unauthorized"))
        async with httpx.AsyncClient() as client:
            result = await YARAifyPlugin(api_key=KEY).enrich(
                IOC(type=IOCType.hash_sha256, value=SHA256), client
            )

        assert result is None

    @respx.mock
    @pytest.mark.asyncio
    async def test_md5_and_sha1_are_supported(self):
        respx.post(_YARAIFY_URL).mock(return_value=httpx.Response(200, json=_YARAIFY_OK))
        async with httpx.AsyncClient() as client:
            for ioc_type, value in (
                (IOCType.hash_md5, "d1148d83091f6eb0d404d5fede1f62fb"),
                (IOCType.hash_sha1, "08550a5978fab63d053ff0c9692f0e5e3689c0ee"),
            ):
                assert await YARAifyPlugin(api_key=KEY).enrich(
                    IOC(type=ioc_type, value=value), client
                )


class TestShodanInternetDB:
    @respx.mock
    @pytest.mark.asyncio
    async def test_ports_and_cves_are_reported(self):
        respx.get("https://internetdb.shodan.io/8.8.8.8").mock(
            return_value=httpx.Response(
                200,
                json={
                    "ip": "8.8.8.8",
                    "ports": [53, 443],
                    "hostnames": ["dns.google"],
                    "tags": ["tor"],
                    "vulns": [],
                    "cpes": [],
                },
            )
        )
        async with httpx.AsyncClient() as client:
            result = await ShodanInternetDBPlugin().enrich(
                IOC(type=IOCType.ipv4, value="8.8.8.8"), client
            )

        assert result is not None
        assert "53" in result.summary and "443" in result.summary
        # "tor" is a notable tag: severity must rise above info.
        assert result.severity == Severity.medium

    @respx.mock
    @pytest.mark.asyncio
    async def test_vulns_raise_severity_to_high(self):
        respx.get("https://internetdb.shodan.io/1.2.3.4").mock(
            return_value=httpx.Response(
                200, json={"ip": "1.2.3.4", "ports": [80], "vulns": ["CVE-2024-0001"]}
            )
        )
        async with httpx.AsyncClient() as client:
            result = await ShodanInternetDBPlugin().enrich(
                IOC(type=IOCType.ipv4, value="1.2.3.4"), client
            )

        assert result is not None
        assert result.severity == Severity.high
        assert "CVE-2024-0001" in result.summary

    @respx.mock
    @pytest.mark.asyncio
    async def test_unknown_ip_404_is_no_data(self):
        respx.get("https://internetdb.shodan.io/192.0.2.1").mock(
            return_value=httpx.Response(404, json={"detail": "No information available"})
        )
        async with httpx.AsyncClient() as client:
            result = await ShodanInternetDBPlugin().enrich(
                IOC(type=IOCType.ipv4, value="192.0.2.1"), client
            )

        assert result is None

    def test_needs_no_api_key(self):
        assert ShodanInternetDBPlugin.requires_api_key is False


class TestRDAP:
    @respx.mock
    @pytest.mark.asyncio
    async def test_domain_registration_data(self):
        respx.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(
                200,
                json={
                    "objectClassName": "domain",
                    "ldhName": "EXAMPLE.COM",
                    "status": ["client transfer prohibited"],
                    "events": [
                        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                    ],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": [
                                "vcard",
                                [
                                    ["version", {}, "text", "4.0"],
                                    ["fn", {}, "text", "RESERVED-EDGE"],
                                ],
                            ],
                        }
                    ],
                    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
                },
            )
        )
        async with httpx.AsyncClient() as client:
            result = await RDAPPlugin().enrich(
                IOC(type=IOCType.domain, value="example.com"), client
            )

        assert result is not None
        assert "EXAMPLE.COM" in result.summary
        assert "RESERVED-EDGE" in result.summary
        assert "registro=1995-08-14" in result.summary
        assert "expira=2027-08-13" in result.summary
        assert result.severity == Severity.info

    @respx.mock
    @pytest.mark.asyncio
    async def test_bootstrap_redirect_is_followed(self):
        respx.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(
                302, headers={"Location": "https://registry.example/domain/EXAMPLE.COM"}
            )
        )
        respx.get("https://registry.example/domain/EXAMPLE.COM").mock(
            return_value=httpx.Response(200, json={"ldhName": "EXAMPLE.COM", "status": ["active"]})
        )
        async with httpx.AsyncClient() as client:
            result = await RDAPPlugin().enrich(
                IOC(type=IOCType.domain, value="example.com"), client
            )

        assert result is not None
        assert "EXAMPLE.COM" in result.summary

    @respx.mock
    @pytest.mark.asyncio
    async def test_ip_uses_the_ip_path(self):
        route = respx.get("https://rdap.org/ip/8.8.8.8").mock(
            return_value=httpx.Response(
                200,
                json={
                    "handle": "NET-8-8-8-0-1",
                    "status": ["active"],
                    "events": [{"eventAction": "registration", "eventDate": "2014-03-14"}],
                    "entities": [
                        {
                            "roles": ["registrant"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]],
                        }
                    ],
                },
            )
        )
        async with httpx.AsyncClient() as client:
            result = await RDAPPlugin().enrich(IOC(type=IOCType.ipv4, value="8.8.8.8"), client)

        assert route.called
        assert result is not None
        assert "Google LLC" in result.summary

    @respx.mock
    @pytest.mark.asyncio
    async def test_suspended_domain_raises_severity(self):
        respx.get("https://rdap.org/domain/suspended.example").mock(
            return_value=httpx.Response(
                200,
                json={"ldhName": "SUSPENDED.EXAMPLE", "status": ["pending delete"]},
            )
        )
        async with httpx.AsyncClient() as client:
            result = await RDAPPlugin().enrich(
                IOC(type=IOCType.domain, value="suspended.example"), client
            )

        assert result is not None
        assert result.severity == Severity.medium

    @respx.mock
    @pytest.mark.asyncio
    async def test_missing_record_404_is_no_data(self):
        respx.get("https://rdap.org/domain/nothing.example").mock(
            return_value=httpx.Response(404, text="not found")
        )
        async with httpx.AsyncClient() as client:
            assert (
                await RDAPPlugin().enrich(IOC(type=IOCType.domain, value="nothing.example"), client)
                is None
            )

    def test_needs_no_api_key(self):
        assert RDAPPlugin.requires_api_key is False


class TestRegistration:
    def test_keyless_sources_are_always_built(self):
        names = {p.name for p in _build_plugins(Settings(abusech_key=None))}
        assert {"shodan_internetdb", "rdap"}.issubset(names)
        assert "yaraify" not in names

    def test_yaraify_is_gated_on_the_abusech_key(self):
        names = {p.name for p in _build_plugins(Settings(abusech_key=KEY))}
        assert "yaraify" in names

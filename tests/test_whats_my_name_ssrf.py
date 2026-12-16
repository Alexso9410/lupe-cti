"""SSRF protection tests for the WhatsMyName plugin (S13, alert #16).

The WhatsMyName dataset is third-party content: its ``uri_check`` templates are
interpolated into outbound HEAD requests. Every URL — freshly fetched or read
from cache — must pass ``enforce_safe_url`` before any request is made, and
entries that fail validation must be skipped without a request.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
import respx

from lupe.enrichment.whats_my_name import WhatsMyNamePlugin
from lupe.models import IOC, IOCType

WMN_DATASET_URL = (
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
)

_PRIVATE_SITE = {
    "name": "Internal",
    "uri_check": "https://10.0.0.1/{account}",
    "e_code": 200,
    "cat": "private",
}

_LINK_LOCAL_SITE = {
    "name": "CloudMetadata",
    "uri_check": "https://169.254.169.254/{account}",
    "e_code": 200,
    "cat": "cloud",
}

_GITHUB_SITE = {
    "name": "GitHub",
    "uri_check": "https://github.com/{account}",
    "e_code": 200,
    "cat": "coding",
}


@pytest.fixture
def clear_cache(tmp_path: Path):
    """Patch the dataset cache path to a temp directory."""
    cache_path = tmp_path / "wmn-data.json"
    with patch("lupe.enrichment.whats_my_name._CACHE_PATH", cache_path):
        yield cache_path


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve every hostname to a public IP so validation is deterministic.

    Without this, ``enforce_safe_url`` performs real DNS lookups whose outcome
    depends on the machine running the tests.
    """

    def _fake_getaddrinfo(host: str, *args: object, **kwargs: object):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]

    monkeypatch.setattr(
        "lupe.security.https_only.socket.getaddrinfo", _fake_getaddrinfo
    )


class TestWhatsMyNameSSRF:
    @pytest.mark.asyncio
    @respx.mock
    async def test_skips_link_local_uri_check(
        self, clear_cache: Path, public_dns: None
    ) -> None:
        """The AWS metadata endpoint must never receive a HEAD request."""
        dataset = {"sites": [_LINK_LOCAL_SITE]}
        respx.get(WMN_DATASET_URL).mock(return_value=httpx.Response(200, json=dataset))
        metadata_route = respx.head("https://169.254.169.254/testuser").mock(
            return_value=httpx.Response(200)
        )

        plugin = WhatsMyNamePlugin()
        ioc = IOC(type=IOCType.username, value="testuser")

        async with httpx.AsyncClient() as client:
            result = await plugin.enrich(ioc, client)

        assert not metadata_route.called
        assert result is not None
        assert result.raw_data["found_count"] == 0

    @pytest.mark.asyncio
    @respx.mock
    async def test_skips_private_uri_check_but_checks_public_site(
        self, clear_cache: Path, public_dns: None
    ) -> None:
        """A private-RFC1918 entry is skipped; the public entry is still checked."""
        dataset = {"sites": [_PRIVATE_SITE, _GITHUB_SITE]}
        respx.get(WMN_DATASET_URL).mock(return_value=httpx.Response(200, json=dataset))
        private_route = respx.head("https://10.0.0.1/testuser").mock(
            return_value=httpx.Response(200)
        )
        respx.head("https://github.com/testuser").mock(return_value=httpx.Response(200))

        plugin = WhatsMyNamePlugin()
        ioc = IOC(type=IOCType.username, value="testuser")

        async with httpx.AsyncClient() as client:
            result = await plugin.enrich(ioc, client)

        assert not private_route.called
        assert result is not None
        assert result.raw_data["found_count"] == 1
        assert result.raw_data["accounts"][0]["site"] == "GitHub"

    @pytest.mark.asyncio
    @respx.mock
    async def test_cached_entries_validated_like_fresh(
        self, clear_cache: Path, public_dns: None
    ) -> None:
        """Entries served from the cache go through the same validation."""
        dataset = {"sites": [_PRIVATE_SITE, _GITHUB_SITE]}
        clear_cache.parent.mkdir(parents=True, exist_ok=True)
        clear_cache.write_text(json.dumps(dataset), encoding="utf-8")

        # The cache is fresh (< TTL), so the dataset must NOT be fetched.
        dataset_route = respx.get(WMN_DATASET_URL).mock(
            return_value=httpx.Response(200, json=dataset)
        )
        private_route = respx.head("https://10.0.0.1/testuser").mock(
            return_value=httpx.Response(200)
        )
        respx.head("https://github.com/testuser").mock(return_value=httpx.Response(200))

        plugin = WhatsMyNamePlugin()
        ioc = IOC(type=IOCType.username, value="testuser")

        async with httpx.AsyncClient() as client:
            result = await plugin.enrich(ioc, client)

        assert not dataset_route.called  # dataset came from cache
        assert not private_route.called  # cached entry still validated
        assert result is not None
        assert result.raw_data["found_count"] == 1
        assert result.raw_data["accounts"][0]["site"] == "GitHub"

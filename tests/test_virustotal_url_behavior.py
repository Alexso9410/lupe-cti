"""VirusTotal URL IOC behavior (S9): lookup-only, never submit for scanning.

The plugin must query for an existing URL report only (GET /urls/{id}).
It must never POST to the /urls scan endpoint, which would make VirusTotal
visit and store bearer-token URLs extracted from analyzed emails.
"""

from __future__ import annotations

import base64

import httpx
import pytest
import respx

from lupe.enrichment.virustotal import _VT_BASE, VirusTotalPlugin
from lupe.models import IOC, IOCType

URL = "https://example.com/reset?token=bearer-secret"


def _url_id(url: str) -> str:
    """VirusTotal URL object id: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()


REPORT_BODY = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "harmless": 38,
                "malicious": 2,
                "suspicious": 0,
                "undetected": 60,
            },
            "reputation": -1,
        }
    }
}


@pytest.fixture
def plugin() -> VirusTotalPlugin:
    return VirusTotalPlugin(api_key="test-key")


@pytest.fixture
def url_ioc() -> IOC:
    return IOC(type=IOCType.url, value=URL)


@respx.mock
async def test_url_lookup_does_not_post_to_scan_endpoint(plugin, url_ioc):
    """No automatic submission: the /urls POST scan endpoint is never called."""
    submit_route = respx.post(f"{_VT_BASE}/urls").mock(
        return_value=httpx.Response(200, json={"data": {"id": "analysis-123"}})
    )
    respx.get(f"{_VT_BASE}/urls/{_url_id(URL)}").mock(
        return_value=httpx.Response(200, json=REPORT_BODY)
    )

    async with httpx.AsyncClient() as client:
        await plugin.enrich(url_ioc, client)

    assert not submit_route.called


@respx.mock
async def test_url_lookup_uses_existing_report(plugin, url_ioc):
    """URLs are looked up by id (unpadded base64) on the /urls endpoint."""
    lookup_route = respx.get(f"{_VT_BASE}/urls/{_url_id(URL)}").mock(
        return_value=httpx.Response(200, json=REPORT_BODY)
    )

    async with httpx.AsyncClient() as client:
        result = await plugin.enrich(url_ioc, client)

    assert lookup_route.called
    assert result is not None
    assert result.summary == "2/100 detections | Reputation: -1"


@respx.mock
async def test_url_with_no_known_report_returns_none(plugin, url_ioc):
    """404 from the lookup means no known report: no submission, no result."""
    respx.get(f"{_VT_BASE}/urls/{_url_id(URL)}").mock(
        return_value=httpx.Response(404)
    )

    async with httpx.AsyncClient() as client:
        result = await plugin.enrich(url_ioc, client)

    assert result is None

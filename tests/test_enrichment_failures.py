"""Tests for per-source failure reporting.

A query that FAILED (401, 429, 5xx, timeout, exception) must be reported
separately from a query that succeeded but found nothing. Conflating both is
what made a dead abuse.ch integration look like "no matches".
"""

import httpx
import pytest
import respx

from lupe.config import Settings
from lupe.enrichment import run_enrichment, run_enrichment_detailed
from lupe.enrichment.base import EnrichmentPlugin
from lupe.enrichment.malwarebazaar import MalwareBazaarPlugin
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

SHA256 = "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"
_MB_URL = "https://mb-api.abuse.ch/api/v1/"

# Explicit settings: never read the developer's .env during tests.
SETTINGS = Settings(abusech_key="test-key", virustotal_key=None)


def _ioc() -> IOC:
    return IOC(type=IOCType.hash_sha256, value=SHA256)


@pytest.fixture
def only_malwarebazaar(monkeypatch):
    """Restrict enrichment to a single plugin so no other source is contacted."""

    def _build(_settings):
        return [MalwareBazaarPlugin(api_key="test-key")]

    monkeypatch.setattr("lupe.enrichment._build_plugins", _build)


class TestFailedQueryIsReported:
    @respx.mock
    async def test_401_is_a_failure_not_an_empty_result(self, only_malwarebazaar):
        respx.post(_MB_URL).mock(return_value=httpx.Response(401, text="unauthorized"))

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.results == []
        assert len(report.failures) == 1
        failure = report.failures[0]
        assert failure.source == "malwarebazaar"
        assert failure.status_code == 401
        assert failure.kind == "http"
        assert "401" in failure.reason

    @respx.mock
    async def test_429_rate_limit_is_a_failure(self, only_malwarebazaar):
        respx.post(_MB_URL).mock(return_value=httpx.Response(429, text="slow down"))

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.results == []
        assert report.failures[0].status_code == 429

    @respx.mock
    async def test_500_is_a_failure(self, only_malwarebazaar):
        respx.post(_MB_URL).mock(return_value=httpx.Response(503, text="unavailable"))

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.failures[0].status_code == 503


class TestEmptyResultIsNotAFailure:
    """A successful query with no data must stay silent — it is not an error."""

    @respx.mock
    async def test_200_without_data_reports_no_failure(self, only_malwarebazaar):
        respx.post(_MB_URL).mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.results == []
        assert report.failures == []

    @respx.mock
    async def test_404_is_no_data_not_a_failure(self, only_malwarebazaar):
        """A 404 on an indicator lookup means the source does not know it."""
        respx.post(_MB_URL).mock(return_value=httpx.Response(404, text="not found"))

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.results == []
        assert report.failures == []

    @respx.mock
    async def test_200_with_data_reports_result(self, only_malwarebazaar):
        respx.post(_MB_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "data": [
                        {
                            "sha256_hash": SHA256,
                            "signature": "WannaCry",
                            "file_type": "exe",
                            "first_seen": "2026-01-01",
                            "tags": ["ransomware"],
                        }
                    ],
                },
            )
        )

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert len(report.results) == 1
        assert report.results[0].source == "malwarebazaar"
        assert report.failures == []


class TestExceptionsAreReported:
    async def test_plugin_exception_is_a_failure(self, monkeypatch):
        class Boom(EnrichmentPlugin):
            name = "boom"
            supported_ioc_types = {IOCType.hash_sha256}

            async def enrich(self, ioc, client):
                raise RuntimeError("connection exploded")

        monkeypatch.setattr("lupe.enrichment._build_plugins", lambda _s: [Boom()])

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.results == []
        assert len(report.failures) == 1
        assert report.failures[0].source == "boom"
        assert report.failures[0].kind == "exception"
        assert "RuntimeError" in report.failures[0].reason

    async def test_secrets_in_exception_text_are_redacted(self, monkeypatch):
        """Failure reasons must never leak API keys embedded in a URL."""

        class Leaky(EnrichmentPlugin):
            name = "leaky"
            supported_ioc_types = {IOCType.hash_sha256}

            async def enrich(self, ioc, client):
                raise RuntimeError(
                    "failed calling https://api.example.com/lookup?key=SUPERSECRETVALUE&x=1"
                )

        monkeypatch.setattr("lupe.enrichment._build_plugins", lambda _s: [Leaky()])

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        reason = report.failures[0].reason
        assert "SUPERSECRETVALUE" not in reason
        assert "https://api.example.com" not in reason


class TestBackwardCompatibility:
    """run_enrichment keeps its exact signature for existing callers."""

    async def test_run_enrichment_returns_plain_list(self, monkeypatch):
        class Ok(EnrichmentPlugin):
            name = "ok"
            supported_ioc_types = {IOCType.hash_sha256}

            async def enrich(self, ioc, client):
                from datetime import datetime, timezone

                return EnrichmentResult(
                    source="ok",
                    ioc_value=ioc.value,
                    severity=Severity.info,
                    summary="fine",
                    raw_data={},
                    enriched_at=datetime.now(timezone.utc),
                )

        monkeypatch.setattr("lupe.enrichment._build_plugins", lambda _s: [Ok()])

        results = await run_enrichment(_ioc(), SETTINGS)

        assert isinstance(results, list)
        assert [r.source for r in results] == ["ok"]


class TestTransportErrorsAreReported:
    """A connection/DNS failure produces no response, so it must be caught separately."""

    async def test_connect_error_is_a_transport_failure(self, monkeypatch):
        class Swallower(EnrichmentPlugin):
            name = "swallower"
            supported_ioc_types = {IOCType.hash_sha256}

            async def enrich(self, ioc, client):
                try:
                    await client.get("https://unreachable.example/x")
                except httpx.RequestError:
                    return None
                return None

        def fake_make_client(transport_errors, response_errors):
            from lupe.enrichment import _RecordingClient

            def handler(request):
                raise httpx.ConnectError("getaddrinfo failed", request=request)

            return _RecordingClient(
                transport=httpx.MockTransport(handler),
                transport_errors=transport_errors,
            )

        monkeypatch.setattr("lupe.enrichment._build_plugins", lambda _s: [Swallower()])
        monkeypatch.setattr("lupe.enrichment._make_client", fake_make_client)

        report = await run_enrichment_detailed(_ioc(), SETTINGS)

        assert report.results == []
        assert len(report.failures) == 1
        failure = report.failures[0]
        assert failure.kind == "transport"
        assert "ConnectError" in failure.reason


class TestApplicationErrorsAreReported:
    """A 200 carrying an explicit rejection is a failure, not a negative result."""

    @respx.mock
    async def test_ipqs_insufficient_credits_is_reported(self, monkeypatch):
        from lupe.enrichment.ipqs import IPQSPlugin

        respx.get(url__startswith="https://ipqualityscore.com/api/json/ip/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "success": False,
                    "message": "You have insufficient credits to make this query.",
                },
            )
        )
        monkeypatch.setattr("lupe.enrichment._build_plugins", lambda _s: [IPQSPlugin(api_key="k")])

        report = await run_enrichment_detailed(IOC(type=IOCType.ipv4, value="8.8.8.8"), SETTINGS)

        assert report.results == []
        assert len(report.failures) == 1
        assert report.failures[0].kind == "api"
        assert "insufficient credits" in report.failures[0].reason

    @respx.mock
    async def test_ipqs_success_still_returns_a_result(self, monkeypatch):
        from lupe.enrichment.ipqs import IPQSPlugin

        respx.get(url__startswith="https://ipqualityscore.com/api/json/ip/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "success": True,
                    "fraud_score": 90,
                    "proxy": True,
                    "country_code": "DE",
                    "ISP": "Example ISP",
                    "active_tor": True,
                },
            )
        )
        monkeypatch.setattr("lupe.enrichment._build_plugins", lambda _s: [IPQSPlugin(api_key="k")])

        report = await run_enrichment_detailed(IOC(type=IOCType.ipv4, value="8.8.8.8"), SETTINGS)

        assert len(report.results) == 1
        assert report.failures == []


class TestFailureRendering:
    def test_failure_table_lists_each_failed_source(self):
        import io

        from rich.console import Console

        from lupe.cli import _build_failure_table
        from lupe.models import SourceFailure

        table = _build_failure_table(
            [
                SourceFailure(
                    source="malwarebazaar",
                    ioc_value=SHA256,
                    kind="http",
                    status_code=401,
                    reason="HTTP 401 Unauthorized",
                ),
                SourceFailure(
                    source="otx",
                    ioc_value=SHA256,
                    kind="exception",
                    reason="TimeoutException: timed out",
                ),
            ]
        )
        # A rich Table must be rendered by a Console; str(table) is only a repr.
        buffer = io.StringIO()
        Console(file=buffer, width=120).print(table)
        rendered = buffer.getvalue()

        assert "malwarebazaar" in rendered
        assert "otx" in rendered
        assert "401" in rendered
        assert "TimeoutException" in rendered

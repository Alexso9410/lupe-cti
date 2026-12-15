from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

import httpx

from lupe.config import Settings
from lupe.enrichment.abuseipdb import AbuseIPDBPlugin
from lupe.enrichment.base import EnrichmentPlugin, _plugin_failure_sink
from lupe.enrichment.blocklist_de import BlocklistDePlugin
from lupe.enrichment.censys import CensysPlugin
from lupe.enrichment.certsh import CertShPlugin
from lupe.enrichment.circl_hashlookup import CIRCLHashlookupPlugin
from lupe.enrichment.crtsh import CrtShPlugin
from lupe.enrichment.emailrep import EmailRepPlugin
from lupe.enrichment.google_safebrowsing import GoogleSafeBrowsingPlugin
from lupe.enrichment.greynoise import GreyNoisePlugin
from lupe.enrichment.hibp import HaveIBeenPwnedPlugin
from lupe.enrichment.holehe import HolehePlugin
from lupe.enrichment.hybrid_analysis import HybridAnalysisPlugin
from lupe.enrichment.ipinfo import IpInfoPlugin
from lupe.enrichment.ipqs import IPQSPhonePlugin, IPQSPlugin
from lupe.enrichment.ipquery import IPQueryPlugin
from lupe.enrichment.malwarebazaar import MalwareBazaarPlugin
from lupe.enrichment.numverify import NumVerifyPlugin
from lupe.enrichment.otx import OTXPlugin
from lupe.enrichment.phishtank import PhishTankPlugin
from lupe.enrichment.phonestatic import PhoneStaticPlugin
from lupe.enrichment.pulsedive import PulsedivePlugin
from lupe.enrichment.rdap import RDAPPlugin
from lupe.enrichment.shodan import ShodanPlugin
from lupe.enrichment.shodan_internetdb import ShodanInternetDBPlugin
from lupe.enrichment.spamhaus import SpamhausPlugin
from lupe.enrichment.threatfox import ThreatFoxPlugin
from lupe.enrichment.urlhaus import URLhausPlugin
from lupe.enrichment.urlscan import URLScanPlugin
from lupe.enrichment.virustotal import VirusTotalPlugin
from lupe.enrichment.whats_my_name import WhatsMyNamePlugin
from lupe.enrichment.whois_plugin import WhoisPlugin
from lupe.enrichment.yaraify import YARAifyPlugin
from lupe.models import IOC, EnrichmentReport, EnrichmentResult, SourceFailure

logger = logging.getLogger(__name__)

_CONCURRENCY_LIMIT = 5

# Matches absolute URLs so credentials embedded in query strings never reach
# logs, the CLI, or an exported report.
_RE_URL = re.compile(r"https?://\S+")


def _safe_reason(text: str, limit: int = 300) -> str:
    """Return an error message with any URL stripped."""
    return _RE_URL.sub("<url redacted>", text)[:limit]


class _RecordingClient(httpx.AsyncClient):
    """AsyncClient that records transport errors.

    Plugins catch ``httpx.RequestError`` and return None. A DNS or connection
    failure produces no response at all, so a response hook cannot observe it;
    intercepting ``send`` is what makes such a failure visible.
    """

    def __init__(self, *args: Any, transport_errors: list[Exception], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._transport_errors = transport_errors

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        try:
            return await super().send(request, **kwargs)
        except httpx.RequestError as exc:
            self._transport_errors.append(exc)
            raise


def _make_client(
    transport_errors: list[Exception], response_errors: list[httpx.Response]
) -> httpx.AsyncClient:
    """Build the per-plugin client used for a single enrichment attempt."""

    async def _record_http_error(response: httpx.Response) -> None:
        """Observe HTTP errors without editing every plugin.

        404 is excluded on purpose: for an indicator lookup it means the source
        does not know this IOC, which is "no data", not a failure.
        """
        if response.status_code >= 400 and response.status_code != 404:
            response_errors.append(response)

    return _RecordingClient(
        event_hooks={"response": [_record_http_error]},
        transport_errors=transport_errors,
    )


def _build_plugins(settings: Settings) -> list[EnrichmentPlugin]:
    """Return the plugin list, including keyed plugins only when their key is set."""
    plugins: list[EnrichmentPlugin] = [
        WhoisPlugin(),
        IpInfoPlugin(),
        PhoneStaticPlugin(),
        WhatsMyNamePlugin(),
        IPQueryPlugin(),
        CertShPlugin(),
        CIRCLHashlookupPlugin(),
        HolehePlugin(),
        BlocklistDePlugin(),
        CrtShPlugin(),
        ShodanInternetDBPlugin(),
        RDAPPlugin(),
    ]

    # abuse.ch services require an Auth-Key header. Without the key they are
    # not built at all: an unauthenticated request would only yield a silent 401.
    if settings.abusech_key:
        plugins.extend(
            [
                MalwareBazaarPlugin(api_key=settings.abusech_key),
                ThreatFoxPlugin(api_key=settings.abusech_key),
                URLhausPlugin(api_key=settings.abusech_key),
                YARAifyPlugin(api_key=settings.abusech_key),
            ]
        )

    # EmailRep: siempre activo (funciona sin key con cuota baja)
    if settings.emailrep_key:
        plugins.append(EmailRepPlugin(api_key=settings.emailrep_key))
    else:
        plugins.append(EmailRepPlugin())

    if settings.googlesb_key:
        plugins.append(GoogleSafeBrowsingPlugin(api_key=settings.googlesb_key))

    if settings.phishtank_key:
        plugins.append(PhishTankPlugin(api_key=settings.phishtank_key))

    if settings.pulsedive_key:
        plugins.append(PulsedivePlugin(api_key=settings.pulsedive_key))

    if settings.abuseipdb_key:
        plugins.append(AbuseIPDBPlugin(api_key=settings.abuseipdb_key))

    if settings.virustotal_key:
        plugins.append(VirusTotalPlugin(api_key=settings.virustotal_key))

    if settings.shodan_key:
        plugins.append(ShodanPlugin(api_key=settings.shodan_key))

    if settings.otx_key:
        plugins.append(OTXPlugin(api_key=settings.otx_key))

    if settings.urlscan_key:
        plugins.append(URLScanPlugin(api_key=settings.urlscan_key))

    if settings.hibp_key:
        plugins.append(HaveIBeenPwnedPlugin(api_key=settings.hibp_key))

    if settings.greynoise_key:
        plugins.append(GreyNoisePlugin(api_key=settings.greynoise_key))

    if settings.ipqs_key:
        plugins.append(IPQSPlugin(api_key=settings.ipqs_key))
        plugins.append(IPQSPhonePlugin(api_key=settings.ipqs_key))

    if settings.numverify_key:
        plugins.append(NumVerifyPlugin(api_key=settings.numverify_key))

    if settings.spamhaus_key or (settings.spamhaus_username and settings.spamhaus_password):
        plugins.append(
            SpamhausPlugin(
                api_key=settings.spamhaus_key or "",
                username=settings.spamhaus_username or "",
                password=settings.spamhaus_password or "",
            )
        )

    if settings.hybrid_analysis_key:
        plugins.append(HybridAnalysisPlugin(api_key=settings.hybrid_analysis_key))

    if settings.censys_id and settings.censys_secret:
        plugins.append(
            CensysPlugin(censys_id=settings.censys_id, censys_secret=settings.censys_secret)
        )

    return plugins


async def run_enrichment_detailed(ioc: IOC, settings: Settings) -> EnrichmentReport:
    """Run all compatible plugins and report both results and failures.

    A source that answered with an error (401, 429, 5xx, timeout, exception) is
    reported in ``failures``. A source that answered successfully but found
    nothing is NOT a failure and stays silent. This distinction is what makes a
    broken integration visible instead of looking like "no matches".
    """
    plugins = _build_plugins(settings)
    compatible = [p for p in plugins if p.supports(ioc.type)]

    semaphore = asyncio.Semaphore(_CONCURRENCY_LIMIT)

    async def _run_one(
        plugin: EnrichmentPlugin,
    ) -> tuple[EnrichmentResult | None, SourceFailure | None]:
        async with semaphore:
            transport_errors: list[Exception] = []
            response_errors: list[httpx.Response] = []
            api_failures: list[str] = []

            token = _plugin_failure_sink.set(api_failures)
            client = _make_client(transport_errors, response_errors)
            try:
                async with client:
                    try:
                        result = await plugin.enrich(ioc, client)
                    except Exception as exc:
                        logger.warning(
                            "Plugin %s raised %s for IOC %r: %s",
                            plugin.name,
                            type(exc).__name__,
                            ioc.value,
                            exc,
                        )
                        return None, SourceFailure(
                            source=plugin.name,
                            ioc_value=ioc.value,
                            kind="exception",
                            reason=_safe_reason(f"{type(exc).__name__}: {exc}"),
                        )
            finally:
                _plugin_failure_sink.reset(token)

            if result is not None:
                return result, None

            # A transport error never produces a response, so it is checked first.
            if transport_errors:
                transport_exc = transport_errors[-1]
                return None, SourceFailure(
                    source=plugin.name,
                    ioc_value=ioc.value,
                    kind="transport",
                    reason=_safe_reason(f"{type(transport_exc).__name__}: {transport_exc}"),
                )

            if response_errors:
                last = response_errors[-1]
                return None, SourceFailure(
                    source=plugin.name,
                    ioc_value=ioc.value,
                    kind="http",
                    status_code=last.status_code,
                    reason=f"HTTP {last.status_code} {last.reason_phrase}",
                )

            # The provider answered 200 but explicitly refused the query
            # (bad key, no credits, plan limit).
            if api_failures:
                return None, SourceFailure(
                    source=plugin.name,
                    ioc_value=ioc.value,
                    kind="api",
                    reason=_safe_reason(api_failures[-1]),
                )

            # Successful query, no data: not a failure.
            return None, None

    outcomes = await asyncio.gather(*(_run_one(p) for p in compatible))
    return EnrichmentReport(
        results=[r for r, _ in outcomes if r is not None],
        failures=[f for _, f in outcomes if f is not None],
    )


async def run_enrichment(ioc: IOC, settings: Settings) -> list[EnrichmentResult]:
    """Run all compatible plugins against an IOC in parallel.

    Signature and behaviour are unchanged for existing callers (CLI, email
    analyzer, Flet views). Use :func:`run_enrichment_detailed` when the caller
    needs to distinguish "no data" from "query failed".
    """
    report = await run_enrichment_detailed(ioc, settings)
    return report.results

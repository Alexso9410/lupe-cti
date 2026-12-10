"""Hybrid Analysis (CrowdStrike Falcon Sandbox) — sandbox verdict for a hash.

The historical ``POST /api/v2/search/hash`` endpoint was withdrawn in API 2.35.0
and now answers ``410 Gone`` for keys created after that date. The supported
per-hash lookup is ``GET /api/v2/overview/<sha256>``, which requires the
``User-Agent: Falcon Sandbox`` header, and the ``www`` host only redirects to the
bare domain, so requests go straight to ``hybrid-analysis.com``.

Only SHA256 is supported: the overview endpoint is keyed by SHA256.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from lupe.enrichment.base import EnrichmentPlugin, report_plugin_failure
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

logger = logging.getLogger(__name__)

_OVERVIEW_URL = "https://hybrid-analysis.com/api/v2/overview/{sha256}"

# The API rejects requests without this User-Agent.
_USER_AGENT = "Falcon Sandbox"


def _severity_for(verdict: str, detections: int) -> Severity:
    normalized = verdict.strip().lower()
    if normalized == "malicious":
        return Severity.critical
    if normalized == "suspicious":
        return Severity.high
    if detections >= 10:
        return Severity.high
    if detections > 0:
        return Severity.medium
    return Severity.info


class HybridAnalysisPlugin(EnrichmentPlugin):
    """Hybrid Analysis — sandbox reports and verdicts for a SHA256 hash."""

    name = "hybrid_analysis"
    supported_ioc_types: set[IOCType] = {IOCType.hash_sha256}
    requires_api_key = True

    def __init__(self, api_key: str = "") -> None:
        self._api_key = api_key

    def _headers(self) -> dict[str, str]:
        return {
            "api-key": self._api_key,
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Fetch the sandbox overview for a SHA256 hash."""
        if not self._api_key or ioc.type != IOCType.hash_sha256:
            return None

        url = _OVERVIEW_URL.format(sha256=ioc.value)
        try:
            response = await client.get(url, headers=self._headers(), timeout=30.0)
        except httpx.RequestError:
            return None

        if response.status_code == 404:
            return None  # no report for this hash: no data

        if response.status_code in (401, 403):
            report_plugin_failure(
                f"Hybrid Analysis: authentication failed (HTTP {response.status_code})"
            )
            return None

        if response.status_code == 429:
            report_plugin_failure("Hybrid Analysis: quota exceeded (HTTP 429)")
            return None

        if response.status_code == 410:
            report_plugin_failure(
                "Hybrid Analysis: the endpoint was retired by the provider (HTTP 410)"
            )
            return None

        if response.status_code != 200:
            return None

        try:
            data: dict = response.json()
        except ValueError:
            report_plugin_failure("Hybrid Analysis: the API returned a non-JSON body")
            return None

        if not isinstance(data, dict) or not data:
            return None

        verdict = str(data.get("verdict") or "unknown")
        family = data.get("vx_family")
        file_type = data.get("type_short") or data.get("type")
        detections = data.get("multiscan_result") or data.get("multiscan_result_av")
        detections = detections if isinstance(detections, int) else 0
        tags = data.get("tags") or []
        whitelisted = bool(data.get("whitelisted"))

        parts: list[str] = [f"veredicto={verdict}"]
        if family:
            parts.append(f"familia={family}")
        if detections:
            parts.append(f"detecciones={detections}")
        if file_type:
            parts.append(f"tipo={str(file_type)[:40]}")
        if tags:
            parts.append(f"tags={','.join(str(t) for t in tags[:3])}")
        if whitelisted:
            parts.append("en lista blanca")

        return EnrichmentResult(
            source=self.name,
            ioc_value=ioc.value,
            severity=_severity_for(verdict, detections),
            summary="Hybrid Analysis: " + " | ".join(parts),
            raw_data={
                "verdict": verdict,
                "vx_family": family,
                "multiscan_result": detections,
                "type": data.get("type"),
                "size": data.get("size"),
                "tags": tags,
                "whitelisted": whitelisted,
            },
            enriched_at=datetime.now(tz=timezone.utc),
        )

"""Shodan InternetDB — free, keyless overview of an IP address.

https://internetdb.shodan.io returns open ports, CPEs, hostnames, tags and
known CVEs. It needs no API key, and answers 404 for an IP it knows nothing
about (which is "no data", not a failure).
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from lupe.enrichment.base import EnrichmentPlugin, report_plugin_failure
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"

# Tags that justify raising severity on their own.
_NOTABLE_TAGS = {"tor", "c2", "malware", "botnet", "compromised", "honeypot"}


class ShodanInternetDBPlugin(EnrichmentPlugin):
    name = "shodan_internetdb"
    supported_ioc_types: set[IOCType] = {IOCType.ipv4, IOCType.ipv6}
    requires_api_key = False

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Fetch port/CVE overview for an IP from InternetDB."""
        try:
            response = await client.get(_INTERNETDB_URL.format(ip=ioc.value), timeout=15.0)
        except httpx.RequestError:
            return None

        if response.status_code == 404:
            return None  # unknown IP: no data
        if response.status_code != 200:
            return None

        try:
            data: dict = response.json()
        except ValueError:
            report_plugin_failure("Shodan InternetDB: the API returned a non-JSON body")
            return None

        ports: list = data.get("ports") or []
        vulns: list = data.get("vulns") or []
        tags: list = data.get("tags") or []
        hostnames: list = data.get("hostnames") or []
        cpes: list = data.get("cpes") or []

        if not any((ports, vulns, tags, hostnames, cpes)):
            return None

        parts: list[str] = []
        if ports:
            parts.append(f"puertos={','.join(str(p) for p in ports[:10])}")
        if vulns:
            parts.append(f"CVEs={','.join(str(v) for v in vulns[:5])}")
        if tags:
            parts.append(f"tags={','.join(str(t) for t in tags[:5])}")
        if hostnames:
            parts.append(f"hostnames={','.join(str(h) for h in hostnames[:3])}")
        if cpes:
            parts.append(f"cpes={','.join(str(c) for c in cpes[:3])}")

        if vulns:
            severity = Severity.high
        elif _NOTABLE_TAGS & {str(t).lower() for t in tags}:
            severity = Severity.medium
        else:
            severity = Severity.info

        return EnrichmentResult(
            source=self.name,
            ioc_value=ioc.value,
            severity=severity,
            summary="InternetDB: " + " | ".join(parts),
            raw_data=data,
            enriched_at=datetime.now(tz=timezone.utc),
        )

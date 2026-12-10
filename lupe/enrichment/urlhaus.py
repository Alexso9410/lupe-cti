from __future__ import annotations

from datetime import datetime, timezone

import httpx

from lupe.enrichment.base import EnrichmentPlugin, report_plugin_failure
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

_URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/"


class URLhausPlugin(EnrichmentPlugin):
    name = "urlhaus"
    supported_ioc_types: set[IOCType] = {
        IOCType.url,
        IOCType.domain,
        IOCType.ipv4,
        IOCType.hash_sha256,
    }
    requires_api_key = True

    def __init__(self, api_key: str = "") -> None:
        self._api_key = api_key

    def _auth_headers(self) -> dict[str, str]:
        """abuse.ch requires an Auth-Key header (mandatory since 2025-06-30)."""
        return {"Auth-Key": self._api_key} if self._api_key else {}

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Query URLhaus for malware distribution URLs and hosts."""
        try:
            if ioc.type == IOCType.url:
                response = await client.post(
                    f"{_URLHAUS_URL}url/",
                    data={"url": ioc.value},
                    headers=self._auth_headers(),
                    timeout=15.0,
                )
            elif ioc.type in {IOCType.domain, IOCType.ipv4}:
                response = await client.post(
                    f"{_URLHAUS_URL}host/",
                    data={"host": ioc.value},
                    headers=self._auth_headers(),
                    timeout=15.0,
                )
            elif ioc.type == IOCType.hash_sha256:
                response = await client.post(
                    f"{_URLHAUS_URL}payload/",
                    data={"sha256_hash": ioc.value},
                    headers=self._auth_headers(),
                    timeout=15.0,
                )
            else:
                return None
        except httpx.RequestError:
            return None

        if response.status_code != 200:
            return None

        try:
            data: dict = response.json()
        except ValueError:
            # URLhaus answers 200 with an empty body when the request body is
            # not form-encoded. Surface it instead of failing silently.
            report_plugin_failure("URLhaus: the API returned a non-JSON body")
            return None

        query_status = data.get("query_status")
        if query_status == "no_results":
            return None

        if ioc.type == IOCType.url:
            if query_status not in {"is_url", "ok"}:
                return None

            threat = data.get("threat", "unknown")
            url_status = data.get("url_status", "unknown")
            tags: list[str] = data.get("tags", []) or []

            severity = Severity.critical if url_status == "online" else Severity.medium

            summary = f"URLhaus: {threat} — status: {url_status}, tags: {tags}"

            return EnrichmentResult(
                source=self.name,
                ioc_value=ioc.value,
                severity=severity,
                summary=summary,
                raw_data=data,
                enriched_at=datetime.now(tz=timezone.utc),
            )

        elif ioc.type in {IOCType.domain, IOCType.ipv4}:
            if query_status not in {"is_host", "ok"}:
                return None

            urls_count = data.get("urls_count", 0)
            tags = data.get("tags", []) or []

            severity = Severity.high if urls_count > 0 else Severity.info

            summary = f"URLhaus: {urls_count} URLs maliciosas asociadas, tags: {tags}"

            return EnrichmentResult(
                source=self.name,
                ioc_value=ioc.value,
                severity=severity,
                summary=summary,
                raw_data=data,
                enriched_at=datetime.now(tz=timezone.utc),
            )

        elif ioc.type == IOCType.hash_sha256:
            if query_status != "ok":
                return None

            tags = data.get("tags", []) or []
            file_type = data.get("file_type", "unknown")

            summary = f"URLhaus payload: tags={tags}, tipo={file_type}"

            return EnrichmentResult(
                source=self.name,
                ioc_value=ioc.value,
                severity=Severity.critical,
                summary=summary,
                raw_data=data,
                enriched_at=datetime.now(tz=timezone.utc),
            )

        return None

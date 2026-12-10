"""YARAify (abuse.ch) — YARA scan results for a file hash.

Requires the abuse.ch Auth-Key (same key as MalwareBazaar/ThreatFox/URLhaus).
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from lupe.enrichment.base import EnrichmentPlugin, report_plugin_failure
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

_YARAIFY_URL = "https://yaraify-api.abuse.ch/api/v1/"


class YARAifyPlugin(EnrichmentPlugin):
    name = "yaraify"
    supported_ioc_types: set[IOCType] = {
        IOCType.hash_md5,
        IOCType.hash_sha1,
        IOCType.hash_sha256,
    }
    requires_api_key = True

    def __init__(self, api_key: str = "") -> None:
        self._api_key = api_key

    def _auth_headers(self) -> dict[str, str]:
        return {"Auth-Key": self._api_key} if self._api_key else {}

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Look up a hash in YARAify's corpus."""
        payload = {"query": "lookup_hash", "search_term": ioc.value}
        try:
            response = await client.post(
                _YARAIFY_URL,
                json=payload,
                headers=self._auth_headers(),
                timeout=20.0,
            )
        except httpx.RequestError:
            return None

        if response.status_code != 200:
            return None

        try:
            body: dict = response.json()
        except ValueError:
            report_plugin_failure("YARAify: the API returned a non-JSON body")
            return None

        if body.get("query_status") != "ok":
            # Unknown hash is a valid negative answer, not a failure.
            return None

        data: dict = body.get("data") or {}
        metadata: dict = data.get("metadata") or {}
        tasks: list = data.get("tasks") or []
        if not metadata and not tasks:
            return None

        parts: list[str] = []
        if tasks:
            parts.append(f"tareas YARA: {len(tasks)}")
        if file_type := metadata.get("file_type_mime"):
            parts.append(f"tipo={file_type}")
        if sightings := metadata.get("sightings"):
            parts.append(f"sightings={sightings}")
        if first_seen := metadata.get("first_seen"):
            parts.append(f"visto={first_seen}")
        if ssdeep := metadata.get("ssdeep"):
            parts.append(f"ssdeep={str(ssdeep)[:28]}")

        summary = "YARAify: " + (" | ".join(parts) if parts else "sin metadatos")
        severity = Severity.high if tasks else Severity.info

        return EnrichmentResult(
            source=self.name,
            ioc_value=ioc.value,
            severity=severity,
            summary=summary,
            raw_data={"metadata": metadata, "task_count": len(tasks)},
            enriched_at=datetime.now(tz=timezone.utc),
        )

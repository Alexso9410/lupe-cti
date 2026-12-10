"""RDAP — registration data for domains and IPs over HTTPS.

RDAP replaces WHOIS: it is machine-readable, works over HTTPS and returns
structured JSON. rdap.org is a bootstrap redirector, so the request follows
redirects to the authoritative registry.
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from lupe.enrichment.base import EnrichmentPlugin, report_plugin_failure
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

_RDAP_URL = "https://rdap.org/{kind}/{value}"

_PATH_BY_TYPE: dict[IOCType, str] = {
    IOCType.domain: "domain",
    IOCType.ipv4: "ip",
    IOCType.ipv6: "ip",
}

# Statuses that are worth more than plain registration data.
_SUSPICIOUS_STATUS = {
    "pending delete",
    "pendingdelete",
    "redemption period",
    "redemptionperiod",
    "suspended",
    "client hold",
    "server hold",
}


class RDAPPlugin(EnrichmentPlugin):
    name = "rdap"
    supported_ioc_types: set[IOCType] = {IOCType.domain, IOCType.ipv4, IOCType.ipv6}
    requires_api_key = False

    @staticmethod
    def _events(data: dict) -> dict[str, str]:
        out: dict[str, str] = {}
        for event in data.get("events") or []:
            if not isinstance(event, dict):
                continue
            action = event.get("eventAction")
            date = event.get("eventDate")
            if action and date:
                out[str(action)] = str(date)[:10]
        return out

    @staticmethod
    def _entity_names(data: dict, role: str) -> list[str]:
        """Return the ``fn`` (display name) of entities holding *role*."""
        names: list[str] = []
        for entity in data.get("entities") or []:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles") or entity.get("role") or []
            if isinstance(roles, str):
                roles = [roles]
            if role not in roles:
                continue
            vcard = entity.get("vcardArray")
            if not isinstance(vcard, list) or len(vcard) < 2:
                continue
            for field in vcard[1]:
                if isinstance(field, list) and len(field) >= 4 and field[0] == "fn":
                    names.append(str(field[3]))
                    break
        return names

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Fetch RDAP registration data for a domain or IP."""
        kind = _PATH_BY_TYPE.get(ioc.type)
        if kind is None:
            return None

        url = _RDAP_URL.format(kind=kind, value=ioc.value)
        try:
            response = await client.get(url, follow_redirects=True, timeout=20.0)
        except httpx.RequestError:
            return None

        if response.status_code == 404:
            return None  # no registration record: no data
        if response.status_code != 200:
            return None

        try:
            data: dict = response.json()
        except ValueError:
            report_plugin_failure("RDAP: the registry returned a non-JSON body")
            return None

        name = data.get("ldhName") or data.get("handle") or ioc.value
        statuses = [str(s) for s in (data.get("status") or [])]
        events = self._events(data)
        registrars = self._entity_names(data, "registrar")
        registrants = self._entity_names(data, "registrant")
        nameservers = [
            str(ns.get("ldhName"))
            for ns in (data.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]

        parts: list[str] = [str(name)]
        if registrars:
            parts.append(f"registrador={registrars[0]}")
        if registrants:
            parts.append(f"registrante={registrants[0]}")
        if registration := events.get("registration"):
            parts.append(f"registro={registration}")
        if expiration := events.get("expiration"):
            parts.append(f"expira={expiration}")
        if statuses:
            parts.append(f"estado={', '.join(statuses[:3])}")
        if nameservers:
            parts.append(f"ns={', '.join(nameservers[:3])}")

        if not (events or statuses or registrars or nameservers):
            return None

        suspicious = {s.lower() for s in statuses} & _SUSPICIOUS_STATUS
        severity = Severity.medium if suspicious else Severity.info

        return EnrichmentResult(
            source=self.name,
            ioc_value=ioc.value,
            severity=severity,
            summary="RDAP: " + " | ".join(parts),
            raw_data={
                "name": name,
                "status": statuses,
                "events": events,
                "registrar": registrars,
                "registrant": registrants,
                "nameservers": nameservers,
            },
            enriched_at=datetime.now(tz=timezone.utc),
        )

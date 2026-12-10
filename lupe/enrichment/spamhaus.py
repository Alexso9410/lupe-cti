"""Spamhaus Intelligence API — IP reputation.

Authentication: Spamhaus does not hand out a static API key. You log in with a
username/password pair (POST /api/v1/login, ``realm: "intel"``) and receive a
temporary JWT valid for 24 hours. Spamhaus asks that clients request only ONE
token per 24-hour window, so the token is cached at module level and reused
across IOCs and runs inside the same process.

A pre-issued token can still be supplied directly through LUPE_SPAMHAUS_KEY.

Lookups: GET /api/intel/v1/byobject/cidr/<DATASET>/listed/live/<IP>
Only IP addresses are queried; domain reputation needs a different endpoint and
is deliberately not advertised until it is verified against the live API.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

import httpx

from lupe.enrichment.base import EnrichmentPlugin, report_plugin_failure
from lupe.models import IOC, EnrichmentResult, IOCType, Severity
from lupe.token_cache import clear_token, load_token, store_token

logger = logging.getLogger(__name__)

_TOKEN_NAMESPACE = "spamhaus"

_LOGIN_URL = "https://api.spamhaus.org/api/v1/login"
_LOOKUP_BASE = "https://api.spamhaus.org/api/intel/v1/byobject/cidr"

# Stay safely inside Spamhaus's 24-hour window.
_TOKEN_TTL_FALLBACK = 23 * 60 * 60

# username -> (token, expiry epoch). Module level on purpose: one login per run.
_token_cache: dict[str, tuple[str, float]] = {}


def _parse_expiry(value: object, now: float) -> float:
    """Return the token expiry as an epoch timestamp."""
    if isinstance(value, int | float) and value > 0:
        # Epoch seconds, or milliseconds if the value is implausibly large.
        return float(value) / (1000 if value > 1e11 else 1)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except ValueError:
            pass
    return now + _TOKEN_TTL_FALLBACK


def clear_token_cache() -> None:
    """Drop cached tokens (used by tests and after an authentication failure)."""
    _token_cache.clear()


class SpamhausPlugin(EnrichmentPlugin):
    """Spamhaus — IP reputation from the Spamhaus Intelligence API."""

    name = "spamhaus"
    supported_ioc_types: set[IOCType] = {IOCType.ipv4, IOCType.ipv6}
    requires_api_key = True

    def __init__(
        self,
        api_key: str = "",
        username: str = "",
        password: str = "",
        dataset: str = "ALL",
    ) -> None:
        self._api_key = api_key
        self._username = username
        self._password = password
        self._dataset = dataset

    async def _token(self, client: httpx.AsyncClient) -> str | None:
        """Return a usable bearer token, logging in at most once per window."""
        if self._api_key:
            return self._api_key
        if not (self._username and self._password):
            return None

        now = time.time()
        cached = _token_cache.get(self._username)
        if cached is not None and cached[1] > now + 60:
            return cached[0]

        # A previous CLI invocation may already hold a valid 24h token. Spamhaus
        # asks for one login per window, so reuse the persisted one first.
        persisted = load_token(_TOKEN_NAMESPACE, self._username)
        if persisted is not None:
            _token_cache[self._username] = persisted
            return persisted[0]

        try:
            response = await client.post(
                _LOGIN_URL,
                json={
                    "username": self._username,
                    "password": self._password,
                    "realm": "intel",
                },
                timeout=15.0,
            )
        except httpx.RequestError:
            return None

        if response.status_code != 200:
            report_plugin_failure(f"Spamhaus: login rejected (HTTP {response.status_code})")
            return None

        try:
            body: dict = response.json()
        except ValueError:
            report_plugin_failure("Spamhaus: login returned a non-JSON body")
            return None

        token = body.get("token")
        if not token:
            report_plugin_failure("Spamhaus: login response contained no token")
            return None

        expiry = _parse_expiry(body.get("expires"), now)
        _token_cache[self._username] = (str(token), expiry)
        store_token(_TOKEN_NAMESPACE, self._username, str(token), expiry)
        return str(token)

    async def enrich(self, ioc: IOC, client: httpx.AsyncClient) -> EnrichmentResult | None:
        """Query Spamhaus for IP reputation."""
        if ioc.type not in self.supported_ioc_types:
            return None

        token = await self._token(client)
        if token is None:
            return None

        url = f"{_LOOKUP_BASE}/{self._dataset}/listed/history/{ioc.value}"
        try:
            response = await client.get(
                url, headers={"Authorization": f"Bearer {token}"}, timeout=15.0
            )
        except httpx.RequestError:
            return None

        if response.status_code in (401, 403):
            # 403 on this API means the token expired; drop it so the next
            # attempt logs in again instead of reusing a dead token.
            _token_cache.pop(self._username, None)
            clear_token(_TOKEN_NAMESPACE, self._username)
            report_plugin_failure(f"Spamhaus: authentication failed (HTTP {response.status_code})")
            return None

        if response.status_code == 404:
            return None  # not listed: no data

        if response.status_code == 451:
            report_plugin_failure("Spamhaus: the query was blocked by their policy")
            return None

        if response.status_code != 200:
            return None

        try:
            data = response.json()
        except ValueError:
            report_plugin_failure("Spamhaus: the API returned a non-JSON body")
            return None

        if not data:
            return None

        results = data.get("results") if isinstance(data, dict) else None
        if not results:
            return None

        entries = [item for item in results if isinstance(item, dict)]
        if not entries:
            return None

        first = entries[0]
        datasets = sorted({str(item.get("dataset", "?")) for item in entries})
        now = time.time()
        active = [
            item
            for item in entries
            if isinstance(item.get("valid_until"), int | float) and float(item["valid_until"]) > now
        ]

        def _date(value: object) -> str:
            if isinstance(value, int | float) and value > 0:
                return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%d")
            return "?"

        parts: list[str] = [f"listado en {', '.join(datasets)}"]
        if active:
            parts.append("VIGENTE")
        if botnet := first.get("botname"):
            parts.append(f"botnet={botnet}")
        if listed := first.get("listed"):
            parts.append(f"visto={_date(listed)}")
        if valid_until := first.get("valid_until"):
            parts.append(f"valido_hasta={_date(valid_until)}")
        if asn := first.get("asn"):
            parts.append(f"ASN={asn}")
        if cc := first.get("cc"):
            parts.append(f"pais={cc}")

        return EnrichmentResult(
            source=self.name,
            ioc_value=ioc.value,
            severity=Severity.high if active else Severity.medium,
            summary="Spamhaus: " + " | ".join(parts),
            raw_data={"entries": entries[:5], "dataset": self._dataset},
            enriched_at=datetime.now(tz=timezone.utc),
        )

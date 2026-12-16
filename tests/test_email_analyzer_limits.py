"""Tests for T7-T8 (S7/S8) — email analyzer LLM prompt PII and enrichment cap.

S7 (alert #19, cwe-359): ``spf_domain`` may contain a full mailbox address
(``smtp.mailfrom=user@example.com``). The phishing prompt must never include
the full mailbox — only the domain — regardless of ``llm_redact_pii``.

S8 (alert #25, cwe-400): enrichment fan-out for IOCs extracted from an email
body must be capped so a crafted email cannot start unbounded concurrent
requests.
"""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import lupe.email_analyzer as email_analyzer
from lupe.email_analyzer import _build_phishing_user_message
from lupe.email_parser import (
    AuthResults,
    ParsedEmail,
    ParsedHeaders,
)
from lupe.models import PhishingScore


def _parsed(
    *,
    spf_domain: str | None,
    dkim_domain: str | None = "example.com",
    body: str = "Hello, please review the attached invoice.",
) -> ParsedEmail:
    return ParsedEmail(
        file_path="/tmp/sample.eml",
        headers=ParsedHeaders(
            from_addr="ceo@corp.example",
            to_addr=["bob@example.com"],
            subject="Invoice",
            date="Mon, 1 Jan 2024 12:00:00 +0000",
            reply_to=None,
            message_id=None,
            x_mailer=None,
        ),
        auth=AuthResults(
            spf="pass",
            dkim="pass",
            dmarc="pass",
            spf_domain=spf_domain,
            dkim_domain=dkim_domain,
        ),
        received_chain=[],
        body_text=body,
        attachments=[],
    )


def _prompt(parsed: ParsedEmail, *, redact_pii: bool) -> str:
    score = PhishingScore(total=0.0, indicators=[], breakdown={})
    return _build_phishing_user_message(parsed, score, {}, redact_pii=redact_pii)


class TestS7SpfMailboxNeverInPrompt:
    """S7: nunca enviar la mailbox completa del remitente al LLM."""

    def test_spf_full_mailbox_not_in_prompt_redact_enabled(self) -> None:
        parsed = _parsed(spf_domain="juan.perez@banco-spoof.com")
        prompt = _prompt(parsed, redact_pii=True)

        assert "juan.perez@banco-spoof.com" not in prompt
        # El dominio sí queda disponible para el análisis de spoofing.
        assert "banco-spoof.com" in prompt

    def test_spf_full_mailbox_not_in_prompt_redact_disabled(self) -> None:
        parsed = _parsed(spf_domain="juan.perez@banco-spoof.com")
        prompt = _prompt(parsed, redact_pii=False)

        # Incluso con redacción PII desactivada, la mailbox completa del
        # campo smtp.mailfrom nunca llega al LLM (solo el dominio).
        assert "juan.perez@banco-spoof.com" not in prompt
        assert "banco-spoof.com" in prompt

    def test_spf_mailbox_with_angle_brackets_not_in_prompt(self) -> None:
        parsed = _parsed(spf_domain="<bounce@evil.example>")
        prompt = _prompt(parsed, redact_pii=True)

        assert "bounce@evil.example" not in prompt
        assert "evil.example" in prompt

    def test_dkim_domain_mailbox_reduced_to_domain(self) -> None:
        parsed = _parsed(
            spf_domain="example.com",
            dkim_domain="selector@evil.example",
        )
        prompt = _prompt(parsed, redact_pii=True)

        assert "selector@evil.example" not in prompt
        assert "evil.example" in prompt

    def test_plain_domain_passes_through(self) -> None:
        parsed = _parsed(spf_domain="legit.example")
        prompt = _prompt(parsed, redact_pii=True)

        assert "legit.example" in prompt

    def test_domain_only_helper_boundaries(self) -> None:
        from lupe.email_analyzer import _domain_only

        assert _domain_only(None) is None
        assert _domain_only("") is None
        assert _domain_only("plain.com") == "plain.com"
        assert _domain_only("user@example.com") == "example.com"
        assert _domain_only("<user@example.com>") == "example.com"
        assert _domain_only("  User <a@b.com> ") == "b.com"


class TestS8EnrichmentFanOutCap:
    """S8: el fan-out de enriquecimiento por análisis de email está acotado."""

    async def test_ioc_enrichment_is_capped(self, monkeypatch) -> None:
        calls: list[str] = []
        active = {"n": 0, "max": 0}

        async def fake_run_enrichment(ioc, settings):
            active["n"] += 1
            active["max"] = max(active["max"], active["n"])
            await asyncio.sleep(0)
            active["n"] -= 1
            calls.append(ioc.value)
            return []

        monkeypatch.setattr(email_analyzer, "run_enrichment", fake_run_enrichment)

        # 60 URLs distintas → 60 IOCs URL + 60 hostnames ≈ 120 IOCs.
        body = "\n".join(f"https://host{i}.example/path{i}" for i in range(60))
        parsed = _parsed(spf_domain="example.com", body=body)
        settings = MagicMock()

        result = await email_analyzer.analyze_email(parsed, settings, no_ai=True)

        cap = email_analyzer._MAX_ENRICHMENT_IOCS
        # Cap documentado y sensible (25).
        assert cap == 25
        # Solo se enriquecen hasta N IOCs.
        assert len(calls) == cap
        assert active["max"] <= cap
        # La detección no se trunca: el resultado conserva todos los IOCs.
        assert len(result.iocs_found) > cap

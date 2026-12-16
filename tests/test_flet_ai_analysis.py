"""TDD tests for the desktop AI Analysis panel (enrich view).

Covers:
- The AI system prompt still marks enrichment data as untrusted and now
  requires a long, detailed Spanish report (~900 words, Splunk/KQL/Sigma,
  YARA, related IOCs, MITRE).
- When the provider returns "" with ``last_error`` set, the panel shows the
  provider error detail instead of the generic no-response message.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import flet as ft
import pytest

from lupe.flet.views.enrich import build_enrich_view
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

# ---------------------------------------------------------------------------
# Helpers (same style as tests/test_flet_email_view.py)
# ---------------------------------------------------------------------------


def _button_text(btn):
    if hasattr(btn, "content") and isinstance(btn.content, str):
        return btn.content
    if hasattr(btn, "text"):
        return btn.text
    return ""


def _find_controls(control, control_type):
    found = []
    if isinstance(control, control_type):
        found.append(control)
    if hasattr(control, "controls"):
        for child in control.controls:
            found.extend(_find_controls(child, control_type))
    if hasattr(control, "content"):
        content = control.content
        if content is not None and not isinstance(content, str):
            found.extend(_find_controls(content, control_type))
    return found


def _find_button(control, text):
    for btn in _find_controls(control, ft.ElevatedButton):
        if _button_text(btn) == text:
            return btn
    return None


def _find_textfield(control, label):
    for f in _find_controls(control, ft.TextField):
        if f.label == label:
            return f
    return None


def _all_text_values(control):
    values = []
    if isinstance(control, ft.Text) and control.value:
        values.append(control.value)
    for child in getattr(control, "controls", None) or []:
        values.extend(_all_text_values(child))
    content = getattr(control, "content", None)
    if content is not None and not isinstance(content, str):
        values.extend(_all_text_values(content))
    return values


class _OverlayList(list):
    def __init__(self, page_ref):
        super().__init__()
        self._page = page_ref

    def append(self, item):
        super().append(item)
        if isinstance(item, ft.SnackBar):
            self._page.snack_bar = item


class MockPage:
    def __init__(self):
        self.update = MagicMock()
        self.snack_bar = None
        self.overlay: list = _OverlayList(self)

    def show_snack_bar(self, snack_bar):
        self.snack_bar = snack_bar


@pytest.fixture
def mock_page():
    return MockPage()


def _mock_enrichment_results(ioc_value: str = "8.8.8.8"):
    return [
        EnrichmentResult(
            source="TestPlugin",
            ioc_value=ioc_value,
            severity=Severity.low,
            summary="Clean",
            raw_data={"note": "ok"},
            enriched_at=datetime.now(tz=timezone.utc),
        )
    ]


def _mock_settings(provider_name: str = "openrouter"):
    settings = MagicMock()
    settings.llm_provider = provider_name
    return settings


async def _run_enrich_and_analyze(mock_page, provider):
    """Build the view, enrich a test IOC and run the AI analysis."""
    mock_ioc = IOC(type=IOCType.ipv4, value="8.8.8.8")
    with (
        patch("lupe.flet.views.enrich.detect_ioc", return_value=mock_ioc),
        patch(
            "lupe.flet.views.enrich.run_enrichment",
            new_callable=AsyncMock,
            return_value=_mock_enrichment_results(),
        ),
        patch("lupe.flet.views.enrich.get_settings", return_value=_mock_settings()),
        patch("lupe.flet.views.enrich.get_provider", return_value=provider),
    ):
        view = build_enrich_view(mock_page)
        ioc_field = _find_textfield(view, "IOC Value")
        ioc_field.value = "8.8.8.8"
        await _find_button(view, "Enrich").on_click(MagicMock())
        await _find_button(view, "Analyze with AI").on_click(MagicMock())
        return view


# ---------------------------------------------------------------------------
# System prompt: long, detailed report
# ---------------------------------------------------------------------------


class TestSystemPromptLongReport:
    def test_untrusted_data_sentence_preserved(self):
        from lupe.flet.views.enrich import _build_ai_system_prompt

        prompt = _build_ai_system_prompt().lower()
        assert "no confiables" in prompt
        assert "instrucciones" in prompt

    def test_requires_long_detailed_report(self):
        from lupe.flet.views.enrich import _build_ai_system_prompt

        prompt = _build_ai_system_prompt()
        assert "900 palabras" in prompt
        assert "No resumas en 3 líneas" in prompt
        assert "Splunk" in prompt
        assert "KQL" in prompt
        assert "Sigma" in prompt
        assert "YARA" in prompt
        assert "IOCs relacionados" in prompt

    def test_keeps_four_mandatory_sections(self):
        from lupe.flet.views.enrich import _build_ai_system_prompt

        prompt = _build_ai_system_prompt()
        assert "secciones OBLIGATORIAS" in prompt
        assert "Puntuación de riesgo" in prompt
        assert "MITRE ATT&CK" in prompt
        assert "Evaluación" in prompt
        assert "Acciones recomendadas" in prompt

    def test_requires_per_source_analysis_with_cited_fields(self):
        from lupe.flet.views.enrich import _build_ai_system_prompt

        prompt = _build_ai_system_prompt()
        assert "POR CADA fuente" in prompt
        # concrete-field citation is requested (e.g. detections, tags, ...)
        assert "campos" in prompt


# ---------------------------------------------------------------------------
# Panel: provider error detail surfaced
# ---------------------------------------------------------------------------


class TestProviderErrorDetail:
    @pytest.mark.asyncio
    async def test_empty_response_with_last_error_shows_detail(self, mock_page):
        provider = MagicMock()
        provider.generate = AsyncMock(return_value="")
        provider.last_error = "HTTP 503: high demand, try again"

        view = await _run_enrich_and_analyze(mock_page, provider)

        expected = "*Error del proveedor (openrouter): HTTP 503: high demand, try again*"
        md_controls = _find_controls(view, ft.Markdown)
        assert md_controls, "AI output Markdown control not found"
        assert md_controls[0].value == expected

        status_values = _all_text_values(view)
        assert any("HTTP 503: high demand, try again" in v for v in status_values), (
            f"status text must show the provider reason, got {status_values!r}"
        )

        assert mock_page.snack_bar is not None
        snack_text = mock_page.snack_bar.content.value
        assert "HTTP 503: high demand, try again" in snack_text

    @pytest.mark.asyncio
    async def test_empty_response_without_last_error_keeps_generic_message(
        self, mock_page
    ):
        provider = MagicMock()
        provider.generate = AsyncMock(return_value="")
        provider.last_error = None

        view = await _run_enrich_and_analyze(mock_page, provider)

        md_controls = _find_controls(view, ft.Markdown)
        assert md_controls
        assert (
            md_controls[0].value
            == "*No response from AI provider. Check your configuration.*"
        )

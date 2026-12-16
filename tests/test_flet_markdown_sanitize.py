"""TDD tests for S10-S12: prompt redaction, Markdown sanitization, email escaping.

Covers:
- S10 (alert #23): desktop AI prompt redacts secrets (lupe/flet/views/enrich.py).
- S11 (alert #20): LLM response sanitized before ft.Markdown; system prompt marks
  enrichment data as untrusted (lupe/flet/views/enrich.py).
- S12 (alert #17): attacker-controlled email values escaped before Markdown
  interpolation (lupe/flet/views/email.py).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import flet as ft
import pytest

from lupe.flet.views.enrich import build_enrich_view
from lupe.models import IOC, EnrichmentResult, IOCType, Severity

# Regex that matches any still-renderable Markdown image construct
RENDERABLE_IMAGE = re.compile(r"!\[[^\]]*\]\(")


# ---------------------------------------------------------------------------
# Helpers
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
    buttons = _find_controls(control, ft.ElevatedButton)
    for btn in buttons:
        if _button_text(btn) == text:
            return btn
    return None


def _find_textfield(control, label):
    fields = _find_controls(control, ft.TextField)
    for f in fields:
        if f.label == label:
            return f
    return None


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


def _make_email_result(subject: str, from_addr: str, to_addrs: list[str], filenames: list[str]):
    headers = SimpleNamespace(
        from_addr=from_addr,
        to_addr=to_addrs,
        subject=subject,
        date="Mon, 01 Jan 2026 10:00:00 +0000",
        reply_to="",
    )
    auth = SimpleNamespace(
        spf="pass",
        spf_domain="",
        dkim="pass",
        dkim_domain="",
        dmarc="pass",
    )
    phishing_score = SimpleNamespace(total=1.0, indicators=[])
    attachments = [
        SimpleNamespace(
            filename=fn,
            mime_type="application/pdf",
            size_bytes=1024,
            is_executable=False,
            sha256="ab" * 32,
        )
        for fn in filenames
    ]
    return SimpleNamespace(
        headers=headers,
        auth=auth,
        phishing_score=phishing_score,
        iocs_found=[],
        attachments=attachments,
    )


# ---------------------------------------------------------------------------
# S11 — shared Markdown output sanitizer (lupe/flet/utils.py)
# ---------------------------------------------------------------------------


class TestSanitizeMarkdownOutput:
    """The shared sanitizer must neutralize renderable remote-image constructs."""

    def test_neutralizes_markdown_image(self):
        from lupe.flet.utils import sanitize_markdown_output

        out = sanitize_markdown_output("Riesgo alto.\n![tracker](https://attacker.example/track.png)")
        assert RENDERABLE_IMAGE.search(out) is None

    def test_markdown_image_url_still_visible_as_text(self):
        from lupe.flet.utils import sanitize_markdown_output

        out = sanitize_markdown_output("![tracker](https://attacker.example/track.png)")
        assert "attacker.example/track.png" in out

    def test_removes_html_img_tag(self):
        from lupe.flet.utils import sanitize_markdown_output

        out = sanitize_markdown_output("<img src=\"https://attacker.example/x.png\">")
        assert RENDERABLE_IMAGE.search(out) is None
        assert "<img" not in out.lower()

    def test_neutralizes_reference_image(self):
        from lupe.flet.utils import sanitize_markdown_output

        out = sanitize_markdown_output("![logo][ref]\n\n[ref]: https://attacker.example/logo.png")
        assert RENDERABLE_IMAGE.search(out) is None

    def test_keeps_plain_markdown_intact(self):
        from lupe.flet.utils import sanitize_markdown_output

        md = "## Riesgo: 3/10\n\n- **Bajo**: indicador limpio.\n"
        assert sanitize_markdown_output(md) == md

    def test_keeps_normal_links_as_links(self):
        from lupe.flet.utils import sanitize_markdown_output

        md = "[Referencia](https://docs.example.com/guide)"
        assert sanitize_markdown_output(md) == md

    def test_idempotent(self):
        from lupe.flet.utils import sanitize_markdown_output

        once = sanitize_markdown_output("![a](https://x.example/a.png) texto")
        assert sanitize_markdown_output(once) == once

    @staticmethod
    def _has_renderable_image(text: str) -> bool:
        """True if *text* still holds any renderable image construct."""
        if re.search(r"<\s*img\b", text, re.IGNORECASE):
            return True
        for m in re.finditer(r"(?<!\\)!\[([^\]]*)\]", text):
            rest = text[m.end() :]
            if rest.startswith("(") or rest.startswith("["):
                return True
            label = m.group(1).strip().lower()
            if label and re.search(
                rf"^ {{0,3}}\[{re.escape(label)}\]:\s*\S", text, re.IGNORECASE | re.MULTILINE
            ):
                return True
        return False

    MALFORMED = '![a](![b "t")\n\n[b]: https://attacker.example/leak.png\n'

    @pytest.mark.parametrize(
        "payload",
        [
            '![a](![b "t")\n\n[b]: https://attacker.example/x.png',
            "![a](![b][c) \n\n[c]: https://attacker.example/x.png",
            "![a](<img src=x> junk)",
            "![a](![![b)\n\n[b]: https://attacker.example/x.png",
        ],
    )
    def test_adversarial_inputs_leave_no_renderable_image(self, payload):
        from lupe.flet.utils import sanitize_markdown_output

        assert not self._has_renderable_image(sanitize_markdown_output(payload))

    def test_fixed_point_on_adversarial_input(self):
        from lupe.flet.utils import sanitize_markdown_output

        once = sanitize_markdown_output(self.MALFORMED)
        assert sanitize_markdown_output(once) == once

    @pytest.mark.parametrize(
        "payload",
        [
            # Extra leading "!" must not turn the emitted notice into ![...].
            '!![a](![b "t")\n\n[b]: https://attacker.example/leak.png',
            '!![a](x "t")\n\n[imagen bloqueada: x]: https://attacker.example/leak.png',
            '!![a](![b "t")\n\n[imagen bloqueada: \\![b]: https://attacker.example/leak.png',
            # Shortcut-reference image resolved by a definition.
            "![label]\n\n[label]: https://attacker.example/x.png",
        ],
    )
    def test_extra_bang_and_shortcut_reference_not_renderable(self, payload):
        from lupe.flet.utils import sanitize_markdown_output

        out = sanitize_markdown_output(payload)
        assert not self._has_renderable_image(out)
        assert sanitize_markdown_output(out) == out


# ---------------------------------------------------------------------------
# S12 — shared Markdown escape helper (lupe/flet/utils.py)
# ---------------------------------------------------------------------------


class TestEscapeMarkdown:
    def test_escapes_image_syntax(self):
        from lupe.flet.utils import escape_markdown

        out = escape_markdown("![preview](https://attacker.example/tracker.png)")
        assert RENDERABLE_IMAGE.search(out) is None

    def test_escapes_link_syntax(self):
        from lupe.flet.utils import escape_markdown

        out = escape_markdown("[click](https://evil.example)")
        assert re.search(r"\[click\]\(https", out) is None

    def test_escapes_html_angle_brackets(self):
        from lupe.flet.utils import escape_markdown

        out = escape_markdown("<img src=x>")
        # Backslash-escaped `\<` is inert: no unescaped HTML tag remains
        assert re.search(r"(?<!\\)<img", out) is None

    def test_plain_text_unchanged_semantics(self):
        from lupe.flet.utils import escape_markdown

        assert escape_markdown("") == ""
        assert escape_markdown("presupuesto 2026") == "presupuesto 2026"


# ---------------------------------------------------------------------------
# S10 — secret redaction of the desktop AI prompt (enrich view)
# ---------------------------------------------------------------------------


class TestEnrichPromptSecretRedaction:
    """The desktop AI prompt must apply redact_secrets like lupe/analysis.py."""

    @pytest.mark.asyncio
    async def test_prompt_with_secret_url_is_redacted(self, mock_page):
        mock_ioc = IOC(type=IOCType.url, value="http://evil.example/x?api_key=supersecret12345678")
        mock_provider = MagicMock()
        mock_provider.generate = AsyncMock(return_value="## Riesgo: 2/10")

        with (
            patch("lupe.flet.views.enrich.detect_ioc", return_value=mock_ioc),
            patch(
                "lupe.flet.views.enrich.run_enrichment",
                new_callable=AsyncMock,
                return_value=_mock_enrichment_results(),
            ),
            patch("lupe.flet.views.enrich.get_settings", return_value=MagicMock()),
            patch("lupe.flet.views.enrich.get_provider", return_value=mock_provider),
        ):
            view = build_enrich_view(mock_page)
            ioc_field = _find_textfield(view, "IOC Value")
            ioc_field.value = "http://evil.example/x?api_key=supersecret12345678"
            enrich_btn = _find_button(view, "Enrich")
            await enrich_btn.on_click(MagicMock())

            ai_btn = _find_button(view, "Analyze with AI")
            await ai_btn.on_click(MagicMock())

            mock_provider.generate.assert_called_once()
            user_prompt = mock_provider.generate.call_args.args[0]
            assert "supersecret12345678" not in user_prompt
            # redact_secrets replaces the whole `api_key=value` match with `***`
            assert "api_key=" not in user_prompt
            assert "?***" in user_prompt


# ---------------------------------------------------------------------------
# S11 — system prompt marks enrichment data as untrusted
# ---------------------------------------------------------------------------


class TestEnrichSystemPromptUntrusted:
    def test_system_prompt_states_data_is_untrusted_not_instructions(self):
        from lupe.flet.views.enrich import _build_ai_system_prompt

        prompt = _build_ai_system_prompt().lower()
        assert "no confiables" in prompt
        assert "instrucciones" in prompt


# ---------------------------------------------------------------------------
# S11 — LLM response sanitized before ft.Markdown assignment
# ---------------------------------------------------------------------------


class TestEnrichOutputSanitized:
    @pytest.mark.asyncio
    async def test_llm_markdown_image_is_not_renderable_in_output(self, mock_page):
        mock_ioc = IOC(type=IOCType.ipv4, value="8.8.8.8")
        injected = "## Riesgo: 3/10\n\n![exfil](https://attacker.example/track.png)"
        mock_provider = MagicMock()
        mock_provider.generate = AsyncMock(return_value=injected)

        with (
            patch("lupe.flet.views.enrich.detect_ioc", return_value=mock_ioc),
            patch(
                "lupe.flet.views.enrich.run_enrichment",
                new_callable=AsyncMock,
                return_value=_mock_enrichment_results(),
            ),
            patch("lupe.flet.views.enrich.get_settings", return_value=MagicMock()),
            patch("lupe.flet.views.enrich.get_provider", return_value=mock_provider),
        ):
            view = build_enrich_view(mock_page)
            ioc_field = _find_textfield(view, "IOC Value")
            ioc_field.value = "8.8.8.8"
            await _find_button(view, "Enrich").on_click(MagicMock())
            await _find_button(view, "Analyze with AI").on_click(MagicMock())

            md_controls = _find_controls(view, ft.Markdown)
            values = [md.value for md in md_controls if md.value]
            assert any(
                "attacker.example/track.png" in v for v in values
            ), "URL evidence must stay visible"
            for v in values:
                msg = f"renderable image in Markdown output: {v!r}"
                assert RENDERABLE_IMAGE.search(v) is None, msg


# ---------------------------------------------------------------------------
# S12 — email report values escaped before Markdown interpolation
# ---------------------------------------------------------------------------


class TestEmailReportEscaping:
    def test_subject_image_injection_not_renderable(self):
        from lupe.flet.views.email import _format_result

        result = _make_email_result(
            subject="![preview](https://attacker.example/tracker.png)",
            from_addr="attacker@example.com",
            to_addrs=["victim@example.com"],
            filenames=["invoice.pdf"],
        )
        out = _format_result(result)
        assert RENDERABLE_IMAGE.search(out) is None

    def test_from_addr_image_injection_not_renderable(self):
        from lupe.flet.views.email import _format_result

        result = _make_email_result(
            subject="Hello",
            from_addr="![a](https://evil.example/a.png)",
            to_addrs=["victim@example.com"],
            filenames=["invoice.pdf"],
        )
        out = _format_result(result)
        assert RENDERABLE_IMAGE.search(out) is None

    def test_attachment_filename_injection_not_renderable(self):
        from lupe.flet.views.email import _format_result

        result = _make_email_result(
            subject="Invoice",
            from_addr="attacker@example.com",
            to_addrs=["victim@example.com"],
            filenames=["receipt![x](https://evil.example/f.png).pdf"],
        )
        out = _format_result(result)
        assert RENDERABLE_IMAGE.search(out) is None

    def test_to_addr_injection_not_renderable(self):
        from lupe.flet.views.email import _format_result

        result = _make_email_result(
            subject="Hi",
            from_addr="attacker@example.com",
            to_addrs=["victim![b](https://evil.example/b.png)@example.com"],
            filenames=["doc.pdf"],
        )
        out = _format_result(result)
        assert RENDERABLE_IMAGE.search(out) is None

    def test_benign_subject_still_shown(self):
        from lupe.flet.views.email import _format_result

        result = _make_email_result(
            subject="Presupuesto 2026",
            from_addr="clean@example.com",
            to_addrs=["victim@example.com"],
            filenames=["doc.pdf"],
        )
        out = _format_result(result)
        assert "Presupuesto 2026" in out

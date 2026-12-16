"""Flet UI utilities for Lupe CTI."""

from __future__ import annotations

import re

import flet as ft

# ---------------------------------------------------------------------------
# Markdown output sanitization (AI Scan alert #20 — indirect prompt injection)
# ---------------------------------------------------------------------------
#
# LLM responses and third-party enrichment data may contain Markdown image
# constructs whose URLs encode IOC/enrichment context; Markdown renderers
# fetch images automatically, leaking analyst context to attacker servers.

_MD_IMAGE_INLINE = re.compile(r"!\[[^\]]*\]\(\s*([^)\s]+)[^)]*\)")
_MD_IMAGE_REFERENCE = re.compile(r"!\[[^\]]*\]\[([^\]]*)\]")
_HTML_IMG_TAG = re.compile(r"<\s*img\b[^>]*>", re.IGNORECASE)
_HTML_IMG_CLOSE_TAG = re.compile(r"</\s*img\s*>", re.IGNORECASE)

# Brackets are escaped so a preceding "!" can never form ![imagen bloqueada: ...].
_BLOCKED_IMAGE_LABEL = r"\[imagen bloqueada: {url}\]"

# Structural characters that could let a captured destination form new
# Markdown syntax once interpolated into the notice. Dots and dashes are left
# alone so the URL stays readable.
_URL_STRUCTURAL = re.compile(r"([\\`\[\]()<>!])")
_UNESCAPED_IMAGE_OPENER = re.compile(r"(?<!\\)!\[")
_MAX_SANITIZE_ROUNDS = 8


def _blocked_notice(captured: str) -> str:
    return _BLOCKED_IMAGE_LABEL.format(url=_URL_STRUCTURAL.sub(r"\\\1", captured))


def _sanitize_round(text: str) -> str:
    result = _HTML_IMG_TAG.sub(" ", text)
    result = _HTML_IMG_CLOSE_TAG.sub(" ", result)
    result = _MD_IMAGE_INLINE.sub(lambda m: _blocked_notice(m.group(1)), result)
    return _MD_IMAGE_REFERENCE.sub(lambda m: _blocked_notice(m.group(1)), result)


def sanitize_markdown_output(text: str) -> str:
    """Neutralize renderable remote-image constructs in Markdown *text*.

    Markdown images (inline and reference style) and HTML ``<img>`` tags are
    replaced by a plain-text notice that keeps the URL visible to the analyst
    but prevents the renderer from fetching it. The captured URL is escaped
    before interpolation and the pass repeats to a bounded fixed point, so a
    replacement can never form a new image construct (including shortcut
    references completed by a definition elsewhere in the text). Regular
    links, code blocks, headers and emphasis are left untouched.
    """
    if not text:
        return text

    result = text
    for _ in range(_MAX_SANITIZE_ROUNDS):
        updated = _sanitize_round(result)
        if updated == result:
            break
        result = updated
    # Any remaining "![" (e.g. a shortcut-reference image) is made inert.
    return _UNESCAPED_IMAGE_OPENER.sub(r"!\\[", result)


# ---------------------------------------------------------------------------
# Markdown escaping (AI Scan alert #17 — Markdown injection in email report)
# ---------------------------------------------------------------------------

_MD_SPECIAL_CHARS = re.compile(r"([\\`*_{}\[\]()#+\-.!<>|])")


def escape_markdown(text: str) -> str:
    """Markdown-escape *text* so it renders as literal text.

    Backslash-escapes the CommonMark structural characters (including image
    and link syntax, inline HTML delimiters and table pipes) so untrusted
    values such as email subjects or attachment filenames cannot inject
    Markdown constructs into a rendered report.
    """
    if not text:
        return text
    return _MD_SPECIAL_CHARS.sub(r"\\\1", text)


def show_snackbar(page: ft.Page, message: str, color: str = "#00ff41") -> None:
    """Show a snackbar in Flet 0.85.3+.

    Args:
        page: The Flet page.
        message: The text to display.
        color: The background color (default: matrix green).
    """
    snack = ft.SnackBar(
        content=ft.Text(message, color=ft.Colors.BLACK),
        bgcolor=color,
    )
    page.overlay.append(snack)
    snack.open = True
    page.update()

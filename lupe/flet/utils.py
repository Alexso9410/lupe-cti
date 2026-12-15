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

_BLOCKED_IMAGE_LABEL = "[imagen bloqueada: {url}]"


def sanitize_markdown_output(text: str) -> str:
    """Neutralize renderable remote-image constructs in Markdown *text*.

    Markdown images (inline and reference style) and HTML ``<img>`` tags are
    replaced by a plain-text notice that keeps the URL visible to the analyst
    but prevents the renderer from fetching it. Regular links, code blocks,
    headers and emphasis are left untouched. Idempotent.
    """
    if not text:
        return text

    result = _HTML_IMG_TAG.sub(" ", text)
    result = _HTML_IMG_CLOSE_TAG.sub(" ", result)
    result = _MD_IMAGE_INLINE.sub(lambda m: _BLOCKED_IMAGE_LABEL.format(url=m.group(1)), result)
    result = _MD_IMAGE_REFERENCE.sub(lambda m: _BLOCKED_IMAGE_LABEL.format(url=m.group(1)), result)
    return result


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

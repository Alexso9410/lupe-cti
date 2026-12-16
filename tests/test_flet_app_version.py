"""Tests for version display in the Flet desktop app (title + home view)."""

from __future__ import annotations

from unittest.mock import MagicMock

import flet as ft

from lupe import __version__
from lupe.flet.theme import CYAN
from lupe.flet.views.home import build_home_view


class MockPage:
    """Minimal mock of ft.Page for testing LupeFletApp.main."""

    def __init__(self):
        self.title = ""
        self.theme_mode = None
        self.theme = None
        self.bgcolor = None
        self.padding = None
        self.window = MagicMock()
        self.update = MagicMock()
        self.add = MagicMock()


class TestAppTitleVersion:
    """Test that the window title includes the version."""

    def test_title_includes_version(self):
        """App title should be 'Lupe CTI v<version>'."""
        from lupe.flet.app import LupeFletApp

        page = MockPage()
        LupeFletApp.main(page)
        assert page.title == f"Lupe CTI v{__version__}"

    def test_app_imports_version(self):
        """App module should import __version__ from lupe."""
        import lupe.flet.app as app_module

        assert app_module.__version__ == __version__


class TestHomeViewVersion:
    """Test that the home view displays the version."""

    def test_home_view_has_version_text(self):
        """Home view should contain a Text control with the version."""
        view = build_home_view(lambda name: None)
        version_texts = [
            t
            for t in _find_texts(view)
            if t.value == f"v{__version__}"
        ]
        assert len(version_texts) == 1

    def test_version_text_styled_with_cyan(self):
        """Version text should use the muted CYAN color like the subtitle."""
        view = build_home_view(lambda name: None)
        version_texts = [
            t
            for t in _find_texts(view)
            if t.value == f"v{__version__}"
        ]
        assert version_texts[0].color == CYAN


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _find_texts(control):
    """Recursively find all ft.Text controls in a control tree."""
    found = []
    if isinstance(control, ft.Text):
        found.append(control)
    if hasattr(control, "controls"):
        for child in control.controls:
            found.extend(_find_texts(child))
    if hasattr(control, "content"):
        content = control.content
        if content is not None and not isinstance(content, str):
            found.extend(_find_texts(content))
    return found

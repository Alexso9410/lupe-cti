"""Tests for the --version flag.

The CLI had no --version option at all: `lupe --version` printed Typer's
"No such option" error panel, and the package version had drifted from
pyproject.toml. The flag now reports the installed metadata.
"""

from __future__ import annotations

from typer.testing import CliRunner

from lupe import __version__
from lupe.cli import app


class TestVersionFlag:
    def test_version_flag_exits_cleanly(self):
        result = CliRunner().invoke(app, ["--version"])

        assert result.exit_code == 0
        assert "lupe" in result.output
        assert __version__ in result.output

    def test_version_is_not_hardcoded_to_a_stale_value(self):
        """The version must come from package metadata, not a duplicate literal."""
        from pathlib import Path

        source = Path("lupe/__init__.py").read_text(encoding="utf-8")
        assert "PackageNotFoundError" in source
        assert '__version__ = "1.0.0"' not in source

    def test_help_still_works(self):
        result = CliRunner().invoke(app, ["--help"])

        assert result.exit_code == 0
        assert "enrich" in result.output

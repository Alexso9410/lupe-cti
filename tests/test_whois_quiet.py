"""Tests for silencing third-party WHOIS noise.

python-whois logs transient socket errors through its own ``whois.whois``
logger. Redirecting file descriptor 2 around the call was fragile and
process-wide; the library's ``quiet`` flag is the supported way to stop it.
"""

from __future__ import annotations

import logging


class TestQuietLookup:
    def test_lookup_requests_quiet_mode(self, monkeypatch):
        """The library logger must be silenced at the source, not at the fd."""
        import whois

        from lupe.enrichment import whois_plugin

        captured: dict[str, object] = {}

        class _Record:
            registrar = "Example Registrar"
            creation_date = None
            expiration_date = None
            name_servers = []
            org = None

        def fake_whois(value: str, **kwargs: object) -> _Record:
            captured["value"] = value
            captured["kwargs"] = kwargs
            return _Record()

        monkeypatch.setattr(whois, "whois", fake_whois)

        result = whois_plugin._run_whois("example.com")

        assert captured["kwargs"].get("quiet") is True
        assert result["registrar"] == "Example Registrar"

    def test_no_stderr_redirection_is_used(self):
        """A process-wide fd swap would swallow other plugins' output."""
        from pathlib import Path

        source = Path("lupe/enrichment/whois_plugin.py").read_text(encoding="utf-8")
        assert "dup2" not in source
        assert "os.open(os.devnull" not in source


class TestLoggingConfiguration:
    def test_setup_logging_silences_the_whois_library_logger(self):
        from lupe.logging_config import setup_logging

        setup_logging("INFO")

        library_logger = logging.getLogger("whois")
        assert library_logger.level >= logging.CRITICAL
        # A NullHandler keeps "no handler could be found" warnings away.
        assert any(isinstance(h, logging.NullHandler) for h in library_logger.handlers)

    def test_own_logger_still_works(self):
        from lupe.logging_config import setup_logging

        logger = setup_logging("INFO")
        assert logger.name == "lupe"
        assert logger.level <= logging.INFO

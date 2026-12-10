"""Shared test configuration.

Global guard: no test may ever write to the developer's real credential file.
`lupe.flet.views.settings.save_settings` resolves its target through
`lupe.env_file.default_env_path()`, so redirecting that function for the whole
session keeps every write inside the pytest temporary directory — including
writes triggered indirectly by GUI view callbacks.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_credential_writes(tmp_path_factory, monkeypatch):
    """Point every credential write at a per-test temporary file."""
    import lupe.env_file

    sandbox = tmp_path_factory.mktemp("credentials") / ".env"
    monkeypatch.setattr(lupe.env_file, "default_env_path", lambda: sandbox)
    return sandbox

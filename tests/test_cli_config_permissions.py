"""Permission tests for `lupe config set` (AI Scan alert #26, CWE-732).

`lupe config set` writes API keys into the `.env` credential file inside the
user config directory. A newly created credential file must be owner-only
(0600) and the config directory owner-only (0700), so other local users cannot
read the keys even under a permissive umask.

POSIX permission assertions are skipped on Windows, matching the convention in
`lupe/integrations/token_cache.py` (`os.chmod` is not meaningful there and
protection relies on the per-user config directory ACL).
"""

from __future__ import annotations

import os
import stat

import pytest
from typer.testing import CliRunner

from lupe.cli import app

runner = CliRunner()


def _on_posix() -> bool:
    return os.name != "nt"


def _mode(path: os.PathLike) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Redirect `lupe config set` at a temporary config directory."""
    d = tmp_path / "config"
    d.mkdir()
    monkeypatch.setattr("lupe.cli.get_config_dir", lambda: d)
    return d


def _set(key: str, value: str):
    """Run `lupe config set` with a fixed permissive umask, like a fresh shell."""
    old = os.umask(0o022)
    try:
        return runner.invoke(app, ["config", "set", key, value])
    finally:
        os.umask(old)


class TestCredentialFilePermissions:
    def test_new_env_file_is_owner_only(self, config_dir):
        """A newly created .env file must not be readable by other users."""
        result = _set("LUPE_VT_KEY", "sk-secret-value")

        assert result.exit_code == 0, result.output
        env = config_dir / ".env"
        assert env.read_text(encoding="utf-8") == "LUPE_VT_KEY=sk-secret-value\n"
        assert "LUPE_VT_KEY" in result.output
        if _on_posix():
            assert _mode(env) == 0o600

    def test_config_directory_is_owner_only(self, config_dir):
        """The command must tighten a world-traversable config directory."""
        if not _on_posix():
            pytest.skip("POSIX modes are not meaningful on Windows")
        config_dir.chmod(0o755)

        result = _set("LUPE_VT_KEY", "sk-secret-value")

        assert result.exit_code == 0, result.output
        assert _mode(config_dir) == 0o700

    def test_existing_loose_file_is_tightened(self, config_dir):
        """An existing 0644 credential file must be tightened to 0600."""
        if not _on_posix():
            pytest.skip("POSIX modes are not meaningful on Windows")
        env = config_dir / ".env"
        env.write_text("LUPE_VT_KEY=old-value\n", encoding="utf-8")
        env.chmod(0o644)

        result = _set("LUPE_VT_KEY", "new-value")

        assert result.exit_code == 0, result.output
        assert env.read_text(encoding="utf-8") == "LUPE_VT_KEY=new-value\n"
        assert _mode(env) == 0o600


class TestWriterRestrictsPermissionsPortable:
    """Platform-portable check of the same contract.

    On Windows the writer must skip the chmod entirely (token_cache
    convention), so real POSIX modes cannot be asserted. To still make the
    contract observable everywhere, this test simulates a POSIX platform and
    asserts the writer restricts the credential file to 0600 and the config
    directory to 0700. On a real POSIX host it yields to the real-mode tests
    above.
    """

    def test_writer_restricts_file_and_directory(self, config_dir, monkeypatch):
        if _on_posix():
            pytest.skip("real-mode variants cover POSIX directly")

        calls: list[tuple[str, int]] = []
        real_chmod = os.chmod

        def spy_chmod(path, mode):
            calls.append((os.fspath(path), mode))
            return real_chmod(path, mode)

        monkeypatch.setattr(os, "name", "posix")
        monkeypatch.setattr(os, "chmod", spy_chmod)

        result = _set("LUPE_VT_KEY", "sk-secret-value")

        assert result.exit_code == 0, result.output
        env = config_dir / ".env"
        assert (os.fspath(env), 0o600) in calls
        assert (os.fspath(config_dir), 0o700) in calls


class TestExistingValuesPreserved:
    def test_update_keeps_unrelated_lines_and_comments(self, config_dir):
        """The permission fix must not change the merge behaviour."""
        env = config_dir / ".env"
        env.write_text(
            "# my secrets\nLUPE_VT_KEY=old-value\n\n# keep this comment\n"
            "LUPE_OLLAMA_MODEL=gemma3:12b\n",
            encoding="utf-8",
        )
        if _on_posix():
            env.chmod(0o600)

        result = _set("LUPE_VT_KEY", "new-value")

        assert result.exit_code == 0, result.output
        text = env.read_text(encoding="utf-8")
        assert "LUPE_VT_KEY=new-value" in text
        assert "old-value" not in text
        assert "# my secrets" in text
        assert "# keep this comment" in text
        assert "LUPE_OLLAMA_MODEL=gemma3:12b" in text
        if _on_posix():
            assert _mode(env) == 0o600

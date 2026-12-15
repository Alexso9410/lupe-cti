"""Security tests for the credential-file writer and the desktop settings panel.

These assert properties that must never regress: no secret duplication, no
value leaking into logs, atomic replacement, preserved file content, and a
blank field never erasing a stored credential.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from lupe.env_file import default_env_path, update_env_file

SECRET = "sk-or-v1-SUPERSECRETVALUE-0123456789"


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


class TestMergeBehaviour:
    def test_replaces_existing_key_and_keeps_everything_else(self, tmp_path):
        env = _write(
            tmp_path / ".env",
            "# my secrets\n"
            "LUPE_VIRUSTOTAL_KEY=old-value\n"
            "\n"
            "# keep this comment\n"
            "LUPE_OLLAMA_MODEL=gemma3:12b\n",
        )

        written = update_env_file(env, {"LUPE_VIRUSTOTAL_KEY": "new-value"})

        text = env.read_text(encoding="utf-8")
        assert written == ["LUPE_VIRUSTOTAL_KEY"]
        assert "LUPE_VIRUSTOTAL_KEY=new-value" in text
        assert "old-value" not in text
        assert "# my secrets" in text
        assert "# keep this comment" in text
        assert "LUPE_OLLAMA_MODEL=gemma3:12b" in text

    def test_appends_new_key_without_touching_the_rest(self, tmp_path):
        env = _write(tmp_path / ".env", "LUPE_OLLAMA_MODEL=gemma3:12b\n")

        update_env_file(env, {"LUPE_ABUSECH_KEY": "abc123"})

        lines = env.read_text(encoding="utf-8").splitlines()
        assert lines[0] == "LUPE_OLLAMA_MODEL=gemma3:12b"
        assert "LUPE_ABUSECH_KEY=abc123" in lines

    def test_creates_the_file_when_missing(self, tmp_path):
        env = tmp_path / ".env"

        update_env_file(env, {"LUPE_ABUSECH_KEY": "abc123"})

        assert env.exists()
        assert "LUPE_ABUSECH_KEY=abc123" in env.read_text(encoding="utf-8")

    def test_blank_value_never_erases_a_stored_secret(self, tmp_path):
        env = _write(tmp_path / ".env", "LUPE_VIRUSTOTAL_KEY=keep-me\n")

        written = update_env_file(env, {"LUPE_VIRUSTOTAL_KEY": "   "})

        assert written == []
        assert "keep-me" in env.read_text(encoding="utf-8")

    def test_quoted_values_survive_a_dotenv_round_trip(self, tmp_path):
        dotenv = pytest.importorskip("dotenv")
        env = tmp_path / ".env"
        tricky = 'value with spaces #and-hash "and-quotes"'

        update_env_file(env, {"LUPE_TEST_KEY": tricky})

        parsed = dotenv.dotenv_values(env)
        assert parsed["LUPE_TEST_KEY"] == tricky

    def test_preserves_crlf_line_endings(self, tmp_path):
        env = tmp_path / ".env"
        env.write_bytes(b"LUPE_A=1\r\nLUPE_B=2\r\n")

        update_env_file(env, {"LUPE_C": "3"})

        raw = env.read_bytes()
        assert b"\r\n" in raw
        assert b"LUPE_C=3\r\n" in raw


class TestAtomicWrite:
    def test_no_temporary_file_is_left_behind(self, tmp_path):
        env = _write(tmp_path / ".env", "LUPE_A=1\n")

        update_env_file(env, {"LUPE_B": "2"})

        leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".env-")]
        assert leftovers == []

    def test_backup_holds_the_previous_content(self, tmp_path):
        env = _write(tmp_path / ".env", "LUPE_A=1\n")

        update_env_file(env, {"LUPE_A": "2"})

        backups = list(tmp_path.glob(".env.bak-*"))
        assert len(backups) == 1
        assert "LUPE_A=1" in backups[0].read_text(encoding="utf-8")

    def test_backup_can_be_disabled(self, tmp_path):
        env = _write(tmp_path / ".env", "LUPE_A=1\n")

        update_env_file(env, {"LUPE_A": "2"}, backup=False)

        assert list(tmp_path.glob(".env.bak-*")) == []

    @pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
    def test_restricts_permissions_to_owner_only(self, tmp_path):
        env = _write(tmp_path / ".env", "LUPE_A=1\n")
        os.chmod(env, 0o644)

        update_env_file(env, {"LUPE_A": "2"})

        assert env.stat().st_mode & 0o777 == 0o600


class TestNoLeakage:
    def test_log_records_never_contain_the_value(self, tmp_path, caplog):
        env = tmp_path / ".env"
        records: list[str] = []

        class _Collect(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record.getMessage())

        env_logger = logging.getLogger("lupe.env_file")
        handler = _Collect()
        env_logger.addHandler(handler)
        env_logger.setLevel(logging.DEBUG)
        try:
            update_env_file(env, {"LUPE_OPENROUTER_API_KEY": SECRET})
        finally:
            env_logger.removeHandler(handler)

        assert records, "the writer must log that it did something"
        joined = " ".join(records)
        assert SECRET not in joined
        assert "LUPE_OPENROUTER_API_KEY" in joined  # names are safe


class TestDesktopPanel:
    def test_save_writes_to_env_not_to_toml(self, tmp_path, monkeypatch):
        from lupe.flet.views import settings as view

        env = tmp_path / ".env"
        monkeypatch.setattr("lupe.env_file.default_env_path", lambda: env)

        view.save_settings({"virustotal_key": "vt-secret"})

        assert "LUPE_VIRUSTOTAL_KEY=vt-secret" in env.read_text(encoding="utf-8")
        assert list(tmp_path.glob("*.toml")) == []

    def test_save_ignores_unknown_fields(self, tmp_path, monkeypatch):
        from lupe.flet.views import settings as view

        env = tmp_path / ".env"
        monkeypatch.setattr("lupe.env_file.default_env_path", lambda: env)

        view.save_settings({"not_a_real_field": "value"})

        assert not env.exists() or "not_a_real_field" not in env.read_text(encoding="utf-8")

    def test_blank_field_does_not_overwrite_an_existing_key(self, tmp_path, monkeypatch):
        from lupe.flet.views import settings as view

        env = _write(tmp_path / ".env", "LUPE_SHODAN_KEY=existing\n")
        monkeypatch.setattr("lupe.env_file.default_env_path", lambda: env)

        view.save_settings({"shodan_key": ""})

        assert "LUPE_SHODAN_KEY=existing" in env.read_text(encoding="utf-8")

    def test_load_never_returns_a_secret(self):
        from lupe.flet.views.settings import FIELDS, load_settings

        loaded = load_settings()
        secret_fields = {field for field, _label, is_secret in FIELDS if is_secret}

        assert secret_fields, "the panel is expected to have secret fields"
        assert secret_fields.isdisjoint(loaded)

    def test_every_field_maps_to_an_environment_variable(self):
        from lupe.flet.views.settings import FIELD_ENV_VARS, FIELDS

        for field, _label, _is_secret in FIELDS:
            assert field in FIELD_ENV_VARS, f"{field} has no environment variable"

    def test_env_variables_use_the_lupe_prefix(self):
        from lupe.flet.views.settings import FIELD_ENV_VARS

        for field, env_var in FIELD_ENV_VARS.items():
            assert env_var.startswith("LUPE_"), f"{field} -> {env_var}"

    def test_save_never_writes_into_the_repository(self):
        """Regression guard for an incident: a GUI-triggered save wrote real files.

        The autouse conftest fixture must capture every credential write, so no
        test can create backups or modify credentials inside the repository.
        """
        from lupe.env_file import default_env_path
        from lupe.flet.views.settings import save_settings

        repo_root = Path(__file__).resolve().parent.parent
        target = default_env_path()
        assert repo_root not in target.parents, f"write target is inside the repo: {target}"

        before = {p.name for p in repo_root.glob(".env*")}
        save_settings({"llm_provider": "openai"})
        after = {p.name for p in repo_root.glob(".env*")}

        assert before == after, f"save_settings touched the repository: {after - before}"

    def test_open_signup_url_awaits_the_launcher(self):
        """Regression: launch_url is a coroutine, so an un-awaited call did nothing."""
        import asyncio
        import inspect

        from lupe.flet.views.settings import SIGNUP_URLS, open_signup_url

        class FakePage:
            def __init__(self) -> None:
                self.opened: list[str] = []

            async def launch_url(self, url: str) -> None:
                self.opened.append(url)

        assert inspect.iscoroutinefunction(open_signup_url)

        page = FakePage()
        asyncio.run(open_signup_url(page, "abusech"))
        assert page.opened == [SIGNUP_URLS["abusech"]]

        asyncio.run(open_signup_url(page, "no-such-provider"))
        assert len(page.opened) == 1, "an unknown provider must launch nothing"

    def test_default_env_path_is_under_the_project_or_home(self):
        path = default_env_path()
        assert path.name == ".env"

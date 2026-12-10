"""Tests for Flet Settings view validation and persistence."""

from __future__ import annotations

import sys

import pytest


class TestSettingsValidation:
    """Tests for API key format validation logic."""

    def test_validate_openai_key_valid(self):
        """OpenAI key starting with sk- passes validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("openai", "sk-test1234567890abcdef") is True

    def test_validate_openai_key_invalid(self):
        """OpenAI key not starting with sk- fails validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("openai", "invalid-key") is False

    def test_validate_anthropic_key_valid(self):
        """Anthropic key starting with sk-ant- passes validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("anthropic", "sk-ant-test1234567890abcdef") is True

    def test_validate_anthropic_key_invalid(self):
        """Anthropic key not starting with sk-ant- fails validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("anthropic", "sk-test123") is False

    def test_validate_openrouter_key_valid(self):
        """OpenRouter key starting with sk-or- passes validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("openrouter", "sk-or-test1234567890abcdef") is True

    def test_validate_openrouter_key_invalid(self):
        """OpenRouter key not starting with sk-or- fails validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("openrouter", "bad-key") is False

    def test_validate_generic_key_nonempty(self):
        """Generic non-empty key passes validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("virustotal", "any-nonempty-key-123") is True

    def test_validate_generic_key_empty(self):
        """Empty key fails validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("virustotal", "") is False

    def test_validate_url_valid(self):
        """Valid URL passes validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("ollama_url", "http://localhost:11434") is True

    def test_validate_url_invalid(self):
        """Invalid URL fails validation."""
        from lupe.flet.views.settings import validate_key_format

        assert validate_key_format("ollama_url", "not-a-url") is False


class TestSettingsPersistence:
    """Settings persist to .env — the single store for credentials.

    Secrets used to go to lupe.toml, which nothing read. These tests pin the new
    contract: writes go to .env, blank fields never erase a key, and load never
    hands a secret back to the UI.
    """

    @pytest.fixture
    def env_path(self, tmp_path, monkeypatch):
        path = tmp_path / "nested" / "dir" / ".env"
        monkeypatch.setattr("lupe.env_file.default_env_path", lambda: path)
        return path

    def test_save_writes_an_env_file(self, env_path):
        from lupe.flet.views.settings import save_settings

        save_settings({"llm_provider": "openai", "openai_key": "sk-test123"})

        text = env_path.read_text(encoding="utf-8")
        assert "LUPE_LLM_PROVIDER=openai" in text
        assert "LUPE_OPENAI_API_KEY=sk-test123" in text

    def test_save_creates_parent_dirs(self, env_path):
        from lupe.flet.views.settings import save_settings

        save_settings({"llm_provider": "openai"})

        assert env_path.exists()

    def test_save_no_longer_writes_a_toml_file(self, env_path, tmp_path):
        from lupe.flet.views.settings import save_settings

        save_settings({"llm_provider": "openai"})

        assert list(tmp_path.rglob("lupe.toml")) == []

    def test_save_file_permissions_unix(self, env_path):
        from lupe.flet.views.settings import save_settings

        if sys.platform == "win32":
            pytest.skip("chmod 600 not applicable on Windows")

        save_settings({"llm_provider": "openai"})

        assert env_path.stat().st_mode & 0o777 == 0o600

    def test_save_no_crash_on_windows(self, env_path):
        from lupe.flet.views.settings import save_settings

        # Must not raise on any platform.
        save_settings({"llm_provider": "openai"})
        assert env_path.exists()

    def test_save_ignores_unknown_fields(self, env_path):
        from lupe.flet.views.settings import save_settings

        save_settings({"test": "value"})

        assert not env_path.exists() or "test=" not in env_path.read_text(encoding="utf-8")

    def test_blank_field_never_erases_a_stored_secret(self, env_path):
        from lupe.flet.views.settings import save_settings

        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text("LUPE_OPENAI_API_KEY=existing-key\n", encoding="utf-8")

        save_settings({"openai_key": ""})

        assert "existing-key" in env_path.read_text(encoding="utf-8")

    def test_load_returns_non_secret_values_only(self, monkeypatch):
        from lupe.config import Settings
        from lupe.flet.views import settings as view

        monkeypatch.setattr(
            "lupe.config.get_settings",
            lambda: Settings(
                llm_provider="openai",
                openai_api_key="sk-should-never-be-returned",
                ollama_base_url="http://localhost:11434",
            ),
        )

        loaded = view.load_settings()

        assert loaded["llm_provider"] == "openai"
        assert loaded["ollama_url"] == "http://localhost:11434"
        assert "openai_key" not in loaded
        assert "sk-should-never-be-returned" not in str(loaded)

    def test_roundtrip_never_returns_the_secret(self, env_path, monkeypatch):
        """A saved key lands in .env but is never handed back for display."""
        from lupe.config import Settings
        from lupe.flet.views import settings as view

        view.save_settings({"anthropic_key": "sk-ant-test123"})

        monkeypatch.setattr(
            "lupe.config.get_settings",
            lambda: Settings(anthropic_api_key="sk-ant-test123"),
        )
        loaded = view.load_settings()

        assert "LUPE_ANTHROPIC_API_KEY=sk-ant-test123" in env_path.read_text(encoding="utf-8")
        assert "anthropic_key" not in loaded

    def test_configured_fields_report_names_only(self, monkeypatch):
        from lupe.config import Settings
        from lupe.flet.views import settings as view

        monkeypatch.setattr(
            "lupe.config.get_settings",
            lambda: Settings(virustotal_key="vt-secret", shodan_key=None),
        )

        configured = view.configured_fields()

        assert "virustotal_key" in configured
        assert "shodan_key" not in configured
        assert all("secret" not in value for value in configured)


class TestSignupUrls:
    """Tests for provider signup URL lookup."""

    def test_signup_urls_defined(self):
        """SIGNUP_URLS dict exists and has expected entries."""
        from lupe.flet.views.settings import SIGNUP_URLS

        assert "openai" in SIGNUP_URLS
        assert "anthropic" in SIGNUP_URLS
        assert "virustotal" in SIGNUP_URLS
        assert "shodan" in SIGNUP_URLS
        assert "abuseipdb" in SIGNUP_URLS

    def test_signup_urls_are_valid(self):
        """All signup URLs start with https://."""
        from lupe.flet.views.settings import SIGNUP_URLS

        for name, url in SIGNUP_URLS.items():
            assert url.startswith("https://"), f"{name} URL should start with https://"

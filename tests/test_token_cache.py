"""Tests for the on-disk API token cache.

The cache exists so a short-lived CLI process reuses a 24-hour token instead of
logging in again. It must never store the password, never reveal the account,
and never break a lookup when it is corrupt.
"""

from __future__ import annotations

import json
import os
import time

import pytest

from lupe.token_cache import clear_token, load_token, store_token

SUBJECT = "user@example.com"
FUTURE = time.time() + 3600


class TestRoundTrip:
    def test_stores_and_loads_a_token(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "jwt-token", FUTURE, path=path)
        loaded = load_token("spamhaus", SUBJECT, path=path)

        assert loaded is not None
        token, expires = loaded
        assert token == "jwt-token"
        assert expires == pytest.approx(FUTURE, abs=1)

    def test_expired_token_is_not_returned(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "old", time.time() - 10, path=path)

        assert load_token("spamhaus", SUBJECT, path=path) is None

    def test_token_close_to_expiry_is_not_returned(self, tmp_path):
        """A token expiring within a minute is useless for a request."""
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "almost", time.time() + 30, path=path)

        assert load_token("spamhaus", SUBJECT, path=path) is None

    def test_namespaces_are_isolated(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "spamhaus-token", FUTURE, path=path)

        assert load_token("otx", SUBJECT, path=path) is None

    def test_clear_removes_only_that_entry(self, tmp_path):
        path = tmp_path / "tokens.json"
        store_token("spamhaus", SUBJECT, "a", FUTURE, path=path)
        store_token("spamhaus", "other@example.com", "b", FUTURE, path=path)

        clear_token("spamhaus", SUBJECT, path=path)

        assert load_token("spamhaus", SUBJECT, path=path) is None
        assert load_token("spamhaus", "other@example.com", path=path) is not None


class TestNoLeakage:
    def test_account_identifier_is_not_stored_in_clear_text(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "jwt-token", FUTURE, path=path)

        raw = path.read_text(encoding="utf-8")
        assert SUBJECT not in raw
        assert "password" not in raw.lower()
        # The token itself must be there, otherwise nothing is cached.
        assert "jwt-token" in raw

    @pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
    def test_file_is_owner_only(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "jwt-token", FUTURE, path=path)

        assert path.stat().st_mode & 0o777 == 0o600


class TestRobustness:
    def test_missing_file_is_not_an_error(self, tmp_path):
        assert load_token("spamhaus", SUBJECT, path=tmp_path / "nope.json") is None

    def test_corrupt_file_is_ignored(self, tmp_path):
        path = tmp_path / "tokens.json"
        path.write_text("{not json", encoding="utf-8")

        assert load_token("spamhaus", SUBJECT, path=path) is None

    def test_wrong_shape_is_ignored(self, tmp_path):
        path = tmp_path / "tokens.json"
        path.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")

        assert load_token("spamhaus", SUBJECT, path=path) is None

    def test_no_temporary_file_is_left_behind(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "jwt-token", FUTURE, path=path)

        assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".tokens-")] == []

    def test_empty_token_is_not_stored(self, tmp_path):
        path = tmp_path / "tokens.json"

        store_token("spamhaus", SUBJECT, "", FUTURE, path=path)

        assert not path.exists()

    def test_tests_never_write_to_the_real_config_dir(self):
        """The autouse conftest fixture must redirect the cache path."""
        import lupe.token_cache as module

        # Look the attribute up on the module at call time, so the monkeypatch
        # installed by conftest is honoured.
        resolved = module.cache_path()

        assert resolved.name == "tokens.json"
        assert "pytest" in str(resolved).lower(), f"cache is not sandboxed: {resolved}"
        assert "appdata\\local\\lupe" not in str(resolved).lower()

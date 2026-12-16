"""Tests for S14 (AI Scan alert #15): restrictive database permissions.

lupe.db.Database must restrict the database parent directory to 0700 and the
database file to 0600 on POSIX, while skipping the chmod on Windows (POSIX
modes are not meaningful there, as in lupe/token_cache.py). Database must
still initialize and store records.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from lupe.db import Database

_FILE_MODE = 0o600
_DIR_MODE = 0o700

_SKIP_WINDOWS = (
    "POSIX permission modes are not meaningful on Windows (os.chmod only "
    "toggles the read-only bit), as in lupe/token_cache.py"
)


def test_db_file_restricted_to_owner(tmp_path):
    """The database file must be chmod 0600 after creation (POSIX only)."""
    if os.name == "nt":
        pytest.skip(_SKIP_WINDOWS)
    path = tmp_path / "data" / "test.db"
    Database(str(path)).close()
    assert stat.S_IMODE(os.stat(path).st_mode) == _FILE_MODE


def test_db_parent_dir_restricted_to_owner(tmp_path):
    """The database parent directory must be chmod 0700 (POSIX only)."""
    if os.name == "nt":
        pytest.skip(_SKIP_WINDOWS)
    path = tmp_path / "data" / "test.db"
    Database(str(path)).close()
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == _DIR_MODE


def test_windows_does_not_chmod(tmp_path, monkeypatch):
    """On Windows the chmod must be skipped entirely (no behavior change)."""
    if os.name != "nt":
        pytest.skip("Windows-only behavior")
    requested: list[tuple[Path, int]] = []

    def spy(path, mode, *args, **kwargs):
        requested.append((path, mode))
        return None

    monkeypatch.setattr(os, "chmod", spy)
    path = tmp_path / "data" / "test.db"
    Database(str(path)).close()
    assert requested == []


def test_posix_branch_requests_owner_only_modes(tmp_path, monkeypatch):
    """The POSIX branch must request 0700 for the dir and 0600 for the file.

    Database._restrict_permissions calls os.chmod directly (not Path.chmod),
    so the spy observes the requested modes on every Python version; the
    exact on-disk modes are asserted by the POSIX-only tests above. This
    spy records the calls and applies them for real.
    """
    if os.name == "nt":
        pytest.skip(_SKIP_WINDOWS)
    path = tmp_path / "data" / "test.db"
    Database(str(path)).close()
    requested: list[tuple[Path, int]] = []

    def spy(p, mode, *args, **kwargs):
        requested.append((p, mode))
        return None

    monkeypatch.setattr(os, "chmod", spy)
    Database._restrict_permissions(path)
    assert (path.parent, _DIR_MODE) in requested
    assert (path, _FILE_MODE) in requested


def test_db_still_initializes_and_stores(tmp_path):
    """Restricting permissions must not break Database init or storage."""
    path = tmp_path / "data" / "test.db"
    db = Database(str(path))
    try:
        ioc_id = db.upsert_ioc("ipv4", "1.2.3.4")
        row = db.get_ioc(ioc_id)
        assert row is not None
        assert row["value"] == "1.2.3.4"
        case_id = db.create_case("Perms", "chmod regression check")
        assert db.get_case(case_id) is not None
    finally:
        db.close()


def test_preexisting_parent_dir_keeps_its_permissions(tmp_path):
    """A parent directory that already existed must not be chmod'ed (R4-001)."""
    if os.name == "nt":
        pytest.skip(_SKIP_WINDOWS)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    path = shared / "test.db"
    Database(str(path)).close()
    assert stat.S_IMODE(os.stat(shared).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(path).st_mode) == _FILE_MODE


def test_only_directories_created_by_database_are_restricted(tmp_path, monkeypatch):
    """The constructor asks to restrict the parent only if it created it."""
    calls: list[bool] = []
    monkeypatch.setattr(
        Database,
        "_restrict_permissions",
        staticmethod(lambda path, restrict_parent=True: calls.append(restrict_parent)),
    )
    existing = tmp_path / "existing"
    existing.mkdir()
    Database(str(existing / "a.db")).close()
    Database(str(tmp_path / "fresh" / "b.db")).close()
    assert calls == [False, True]


def test_restrict_parent_false_leaves_parent_untouched(tmp_path, monkeypatch):
    """With restrict_parent=False only the file chmod must be requested."""
    if os.name == "nt":
        pytest.skip(_SKIP_WINDOWS)
    path = tmp_path / "test.db"
    path.touch()
    requested: list[tuple[Path, int]] = []
    monkeypatch.setattr(os, "chmod", lambda p, mode, *a, **k: requested.append((p, mode)))
    Database._restrict_permissions(path, restrict_parent=False)
    assert requested == [(path, _FILE_MODE)]

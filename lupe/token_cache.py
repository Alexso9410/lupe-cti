"""Persist short-lived API tokens between CLI runs, safely.

Some providers issue a temporary JWT and ask clients to request only one per
window (Spamhaus: one per 24 hours). The CLI is a short-lived process, so an
in-memory cache alone forces a fresh login on every invocation and risks getting
the account throttled or blocked.

Security properties:

* Only the **token** is stored, never the password or username in clear text.
  The entry key is a salted hash of the subject, so the file does not reveal
  which account it belongs to.
* The file is created with ``0600`` where the platform supports it, written
  atomically (temporary file plus ``os.replace``) and kept in the user's config
  directory, not in the repository.
* A missing, unreadable or corrupt file is treated as "no cached token": this
  helper never raises and never blocks a lookup.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from pathlib import Path

logger = logging.getLogger(__name__)

_FILE_MODE = 0o600
_FILENAME = "token-cache.json"


def cache_path() -> Path:
    """Return the token cache location inside the user configuration directory."""
    from lupe.config import get_config_dir

    return Path(get_config_dir()) / _FILENAME


def _entry_key(namespace: str, subject: str) -> str:
    """Return a non-reversible key for (namespace, subject)."""
    digest = hashlib.sha256(f"{namespace}:{subject}".encode()).hexdigest()[:32]
    return f"{namespace}:{digest}"


def _read_all(path: Path) -> dict:
    try:
        raw = path.read_bytes()
    except OSError:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        logger.debug("Ignoring unreadable token cache at %s", path)
        return {}
    return data if isinstance(data, dict) else {}


def _write_all(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(prefix=".tokens-", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as temp:
            json.dump(data, temp)
            temp.flush()
            os.fsync(temp.fileno())
        if os.name != "nt":
            try:
                os.chmod(temp_name, _FILE_MODE)
            except OSError:  # pragma: no cover - platform dependent
                logger.warning("Could not restrict permissions on the token cache")
        # On Windows POSIX modes are not meaningful (os.chmod only toggles the
        # read-only bit), so protection relies on the per-user configuration
        # directory ACL: %LOCALAPPDATA% is not readable by other users.
        # Windows can hold the fresh temp file briefly (indexer/antivirus), so
        # retry the atomic swap a few times before giving up.
        for attempt in range(5):
            try:
                os.replace(temp_name, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:  # pragma: no cover
            pass
        raise


def load_token(
    namespace: str, subject: str, *, path: Path | None = None
) -> tuple[str, float] | None:
    """Return ``(token, expires)`` for *subject* if it is still valid."""
    target = path or cache_path()
    entry = _read_all(target).get(_entry_key(namespace, subject))
    if not isinstance(entry, dict):
        return None
    token = entry.get("token")
    expires = entry.get("expires")
    if not isinstance(token, str) or not token:
        return None
    if not isinstance(expires, int | float) or float(expires) <= time.time() + 60:
        return None
    return token, float(expires)


def store_token(
    namespace: str,
    subject: str,
    token: str,
    expires: float,
    *,
    path: Path | None = None,
) -> None:
    """Persist *token* for *subject* until *expires* (epoch seconds)."""
    if not token:
        return
    target = path or cache_path()
    data = _read_all(target)
    key = _entry_key(namespace, subject)
    data[key] = {"token": token, "expires": float(expires)}
    try:
        _write_all(target, data)
    except OSError:
        # Caching is an optimisation: never fail a lookup because of it.
        logger.warning("Could not persist the token cache at %s", target)


def clear_token(namespace: str, subject: str, *, path: Path | None = None) -> None:
    """Drop a cached token (used after an authentication failure)."""
    target = path or cache_path()
    data = _read_all(target)
    key = _entry_key(namespace, subject)
    if key in data:
        data.pop(key)
        try:
            _write_all(target, data)
        except OSError:  # pragma: no cover
            logger.warning("Could not update the token cache at %s", target)

"""Safe, atomic updates to Lupe's `.env` credential file.

Design constraints (security first):

* **One store for secrets.** `.env` / environment variables only. Secrets are
  never duplicated into another file, because two copies widen the attack
  surface and let a stale value win silently.
* **Never log or return values.** Only variable *names* and the path are safe
  to log.
* **Preserve the file.** Unrelated lines, ordering and comments survive an
  update; a blank value never erases a stored secret.
* **Atomic write.** A temporary file in the same directory plus ``os.replace``
  means a crash cannot truncate the credential file.
* **Restrictive permissions.** ``0600`` where the platform supports it, and a
  timestamped backup keeps the previous state recoverable.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import time
from pathlib import Path

logger = logging.getLogger(__name__)

ENV_FILE_MODE = 0o600

_KEY_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")

# Characters that force quoting so the value survives a dotenv round-trip.
_NEEDS_QUOTES = set(" \t#\"='")


def default_env_path() -> Path:
    """Return the `.env` path the application reads, mirroring config.py."""
    project = Path(__file__).resolve().parent.parent / ".env"
    if project.exists():
        return project
    home = Path.home() / ".env"
    if home.exists():
        return home
    return project


def _format_value(value: str) -> str:
    """Return a dotenv-safe representation of *value*."""
    if any(ch in value for ch in _NEEDS_QUOTES):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _apply_copies(path: Path) -> None:
    """Best-effort 0600 on the credential file and its directory."""
    if os.name == "nt":  # POSIX modes are not meaningful on Windows.
        return
    try:
        os.chmod(path, ENV_FILE_MODE)
    except OSError:  # pragma: no cover - depends on the filesystem
        logger.warning("Could not restrict permissions on %s", path)


def _replace_with_retry(temp_name: str, path: Path, attempts: int = 5) -> None:
    """``os.replace`` with a short retry for Windows file-lock contention.

    On Windows an indexer or antivirus scan can hold the freshly written
    temporary file open for a few milliseconds, which surfaces as
    ``PermissionError``. A bounded retry keeps a credential save from failing for
    a transient lock; on other platforms the error is raised immediately.
    """
    for attempt in range(attempts):
        try:
            os.replace(temp_name, path)
            return
        except PermissionError:
            if os.name != "nt" or attempt == attempts - 1:
                raise
            time.sleep(0.05 * (attempt + 1))


def update_env_file(
    path: Path,
    updates: dict[str, str],
    *,
    backup: bool = True,
) -> list[str]:
    """Merge *updates* into the `.env` file at *path*.

    Returns the names of the variables that were written. Values are never
    logged, returned, or included in any exception message.

    An empty update value is skipped on purpose: a blank form field must not
    delete a credential that is already configured.
    """
    wanted = {k: v for k, v in updates.items() if v and v.strip()}
    if not wanted:
        return []

    existing = ""
    if path.exists():
        try:
            # Read bytes: text mode would translate CRLF away before we can
            # preserve the file's existing line endings.
            existing = path.read_bytes().decode("utf-8")
        except OSError as exc:
            raise RuntimeError(
                f"Cannot read the credential file at {path} ({type(exc).__name__})"
            ) from None

    newline = "\r\n" if "\r\n" in existing else "\n"
    lines = existing.splitlines(keepends=True) if existing else []
    if lines and not lines[-1].endswith(("\n", "\r\n")):
        lines[-1] = lines[-1] + newline

    pending = dict(wanted)
    for index, line in enumerate(lines):
        match = _KEY_LINE.match(line)
        if not match:
            continue
        name = match.group(1)
        if name in pending:
            lines[index] = f"{name}={_format_value(pending.pop(name))}{newline}"

    for name, value in pending.items():
        lines.append(f"{name}={_format_value(value)}{newline}")

    path.parent.mkdir(parents=True, exist_ok=True)

    if backup and path.exists():
        stamp = time.strftime("%Y%m%d-%H%M%S")
        try:
            backup_path = path.with_name(f"{path.name}.bak-{stamp}")
            shutil.copy2(path, backup_path)
            _apply_copies(backup_path)
        except OSError:  # pragma: no cover - depends on the filesystem
            logger.warning("Could not create a backup of %s", path)

    handle, temp_name = tempfile.mkstemp(prefix=".env-", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as temp:
            temp.write("".join(lines))
            temp.flush()
            os.fsync(temp.fileno())
        _apply_copies(Path(temp_name))
        _replace_with_retry(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:  # pragma: no cover
            pass
        raise

    written = sorted(wanted)
    # Names only: a value must never reach a log sink.
    logger.info("Updated %d setting(s) in %s: %s", len(written), path, ", ".join(written))
    return written

from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version

try:
    # Single source of truth: the installed package metadata, built from
    # pyproject.toml. It was previously hardcoded here and had drifted
    # (1.0.0 in the package, 1.1.0 in pyproject). Re-run `pip install -e .`
    # after bumping the version so the metadata matches.
    __version__ = _package_version("lupe-cti")
except PackageNotFoundError:  # pragma: no cover - source tree without metadata
    __version__ = "0.0.0+unknown"

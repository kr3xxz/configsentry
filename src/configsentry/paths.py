"""Where a path really leads: links and junctions are followed before two places are compared."""

from __future__ import annotations

import os
from pathlib import Path

__all__ = ["is_within", "scan_base"]


def scan_base(target: Path) -> Path:
    """The directory that relative paths are reported against."""
    resolved = Path(os.path.realpath(target))
    return resolved.parent if resolved.is_file() else resolved


def is_within(path: str | Path, base: str | Path) -> bool:
    """True when the real location of `path` is `base` or lies below it."""
    real = os.path.realpath(path)
    real_base = os.path.realpath(base)
    try:
        return os.path.commonpath([real, real_base]) == real_base
    except ValueError:  # different drives on Windows
        return False

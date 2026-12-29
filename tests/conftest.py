"""pytest configuration shared by all tests."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def pytest_configure(config: pytest.Config) -> None:
    """Keep pytest's temporary folders inside the project.

    This machine runs several projects at once and they share the system temp folder; another
    project's clean-up removed `%TEMP%/pytest-of-<user>` while this suite was running. A
    project-local base folder cannot be touched by the neighbours (and nothing is written
    outside the project folder).
    """
    if not config.option.basetemp:
        config.option.basetemp = str(ROOT / ".pytest-tmp")

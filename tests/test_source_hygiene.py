"""Guard against invisible or control characters creeping into the project's own source files."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_CONTROLS = {9, 10, 13}  # tab, LF, CR
INVISIBLE_RANGES = ((0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x2069), (0xFEFF, 0xFEFF))


def _source_files() -> list[Path]:
    files = [*ROOT.joinpath("src").rglob("*.py"), *ROOT.joinpath("tests").glob("*.py")]
    files += [*ROOT.joinpath("src").rglob("*.yaml"), *ROOT.joinpath("src").rglob("*.j2")]
    files += [*ROOT.joinpath("src").rglob("*.css"), *ROOT.joinpath("src").rglob("*.js")]
    files += [*ROOT.joinpath("src").rglob("*.json"), *ROOT.joinpath("scripts").glob("*.py")]
    # Documents too: a backslash sequence in a patch once put a form feed into HANDOFF.md.
    files += [*ROOT.joinpath("docs").glob("*.md"), *ROOT.glob("*.md"), *ROOT.joinpath("tests", "schemas").glob("*.md")]
    return sorted(files)


def _bad_characters(text: str) -> list[str]:
    bad = []
    for char in text:
        code = ord(char)
        if (
            (code < 32 and code not in ALLOWED_CONTROLS)
            or 0x7F <= code <= 0x9F
            or any(low <= code <= high for low, high in INVISIBLE_RANGES)
        ):
            bad.append(hex(code))
    return bad


def _text_files() -> list[Path]:
    """Every text file that belongs to the repository (not the fixtures: some are odd on purpose)."""
    files = _source_files()
    files += [ROOT / name for name in ("pyproject.toml", "requirements.txt", "requirements-dev.txt")]
    files += [ROOT / ".gitignore", ROOT / ".gitattributes", ROOT / "corpora" / "SOURCES.md"]
    files += [*ROOT.joinpath("scripts").glob("*.ps1"), *ROOT.joinpath("tests", "schemas").glob("*.json")]
    files += [path for path in ROOT.joinpath("examples").rglob("*") if path.is_file()]
    return sorted(path for path in set(files) if path.exists())


def test_text_files_use_lf_line_endings() -> None:
    """The tests compare exact bytes. `.gitattributes` asks Git to keep LF on every platform."""
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "* text=auto eol=lf" in attributes
    files = _text_files()
    assert len(files) > 100
    with_cr = [path.relative_to(ROOT).as_posix() for path in files if b"\r" in path.read_bytes()]
    assert not with_cr, f"CR line endings (check the repository out with LF, see .gitattributes): {with_cr}"


@pytest.mark.parametrize("path", _source_files(), ids=lambda p: p.relative_to(ROOT).as_posix())
def test_source_file_has_no_control_or_invisible_characters(path: Path) -> None:
    data = path.read_bytes()
    assert b"\x00" not in data, "NUL byte in source file"
    assert not _bad_characters(data.decode("utf-8")), "control or invisible character in source file"

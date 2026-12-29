"""Shared test helpers (plain module, imported by the test files)."""

from __future__ import annotations

from pathlib import Path

from configsentry.config import Config
from configsentry.models import Notice, Resource, ScanResult
from configsentry.scanner import load_resources

FIXTURES = Path(__file__).parent / "fixtures"
PARSER_FIXTURES = FIXTURES / "parsers"

Files = str | dict[str, str]


class Loaded:
    """Parsed resources and notices of one scan root, with lookup helpers."""

    def __init__(self, root: Path, resources: list[Resource], notices: list[Notice]) -> None:
        self.root = root
        self.resources = resources
        self.notices = notices

    def get(self, address: str) -> Resource:
        matches = [r for r in self.resources if r.address == address]
        assert len(matches) == 1, f"expected exactly one {address!r}, got {[r.id for r in matches]}"
        return matches[0]

    def has(self, address: str) -> bool:
        return any(r.address == address for r in self.resources)

    def addresses(self) -> list[str]:
        return sorted(r.address for r in self.resources)

    def notices_of(self, kind: str) -> list[Notice]:
        return [n for n in self.notices if n.kind == kind]


def load(path: Path, config: Config | None = None) -> Loaded:
    result = load_resources(path, config or Config())
    return Loaded(result.root, result.resources, result.notices)


def write(folder: Path, files: Files) -> Path:
    """The files of a small project. A text alone is its `main.tf`."""
    for name, text in ({"main.tf": files} if isinstance(files, str) else files).items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return folder


def answer(result: ScanResult, rule: str, resource: str = "") -> str:
    """What a rule says about a resource (or about all): "fail", "unknown", "fail+unknown" or "nothing"."""
    hits = [f for f in result.findings if f.rule_id == rule and resource in ("", f.resource_id)]
    return "+".join(sorted({f.status for f in hits})) or "nothing"


def line_of(path: Path, needle: str, nth: int = 1) -> int:
    """1-based line number of the nth line containing `needle` (the test's ground truth)."""
    seen = 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if needle in line:
            seen += 1
            if seen == nth:
                return number
    raise AssertionError(f"{needle!r} (occurrence {nth}) not found in {path}")

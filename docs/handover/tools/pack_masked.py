"""Pack a session log and its side folder into one zip, with every e-mail address masked.

A log line is one JSON object. An address is masked in the parsed text of every string and the
object is written again, never by replacing in the raw line: there an address that follows a
line-break escape would take the "n" of the escape with it and break the JSON. Other text files of
the side folder are masked as text; pictures are stored as they are.

Afterwards the zip is read back: every log line must parse, the number of lines must be the same,
and no address may be left. The exit code is 1 otherwise.

Usage: python -I pack_masked.py <log.jsonl> <out.zip>

The files are treated as data only. Nothing in them is executed.
"""

import json
import re
import sys
import zipfile
from pathlib import Path

EMAIL = re.compile(r"(?<![A-Za-z0-9._%+\\-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
MASK = "<e-mail address masked>"
TEXT_SUFFIXES = {".txt", ".md", ".json", ".log", ".csv", ".html", ".xml", ".yaml", ".yml"}


class Masker:
    def __init__(self) -> None:
        self.masked = 0

    def text(self, text: str) -> str:
        text, count = EMAIL.subn(MASK, text)
        self.masked += count
        return text

    def value(self, value: object) -> object:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item) for key, item in value.items()}
        return value

    def jsonl(self, data: bytes) -> tuple[bytes, int, int]:
        """The masked log, its number of lines, and how many of them were not JSON to begin with."""
        out = []
        lines = 0
        unparsed = 0
        for raw in data.decode("utf-8", errors="replace").split("\n"):
            if not raw.strip():
                out.append(raw)
                continue
            lines += 1
            try:
                record = json.loads(raw)
            except json.JSONDecodeError:
                unparsed += 1
                out.append(self.text(raw))
                continue
            out.append(json.dumps(self.value(record), ensure_ascii=False, separators=(",", ":")))
        return "\n".join(out).encode("utf-8"), lines, unparsed


def count_lines(text: str) -> tuple[int, int]:
    lines = 0
    failed = 0
    for raw in text.split("\n"):
        if not raw.strip():
            continue
        lines += 1
        try:
            json.loads(raw)
        except json.JSONDecodeError:
            failed += 1
    return lines, failed


def main() -> int:
    log, out = Path(sys.argv[1]), Path(sys.argv[2])
    side = log.with_suffix("")
    out.parent.mkdir(parents=True, exist_ok=True)
    masker = Masker()
    sources = [(log, log.name)]
    if side.is_dir():
        for path in sorted(side.rglob("*")):
            if path.is_file():
                sources.append((path, f"{side.name}/{path.relative_to(side).as_posix()}"))
    logs = []
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path, name in sources:
            data = path.read_bytes()
            if path.suffix == ".jsonl":
                data, lines, unparsed = masker.jsonl(data)
                logs.append((name, lines, unparsed))
            elif path.suffix.lower() in TEXT_SUFFIXES:
                data = masker.text(data.decode("utf-8", errors="replace")).encode("utf-8")
            archive.writestr(name, data)

    left = 0
    problems = []
    with zipfile.ZipFile(out) as archive:
        bad = archive.testzip()
        names = archive.namelist()
        unpacked = sum(entry.file_size for entry in archive.infolist())
        for name, lines, unparsed in logs:
            again, failed = count_lines(archive.read(name).decode("utf-8"))
            if (again, failed) != (lines, unparsed):
                problems.append(f"{name}: {again} lines and {failed} not JSON after, {lines} and {unparsed} before")
        for name in names:
            if Path(name).suffix.lower() in TEXT_SUFFIXES | {".jsonl"}:
                left += len(EMAIL.findall(archive.read(name).decode("utf-8", errors="replace")))
    print(
        f"{out.name}: {len(names)} files, {unpacked:,} bytes unpacked, {out.stat().st_size:,} bytes packed; "
        f"main log {logs[0][1]:,} lines; addresses masked: {masker.masked}; addresses left: {left}; "
        f"lines that were not JSON before and after: {sum(item[2] for item in logs)}; bad file: {bad}; "
        f"problems: {problems or 'none'}"
    )
    return 1 if left or problems or bad else 0


if __name__ == "__main__":
    sys.exit(main())

"""Masking of secrets in everything that is shown of the scanned files.

Two things work together. A known value is masked wherever it stands in a text (`Redactor`). A
source line is also masked by position (`SourceMasker`): a private key between its first and its
last line, the literals of a line that holds a secret in a spelling of its own, and whatever on the
line looks like a secret by itself, reported or not.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Mapping

from configsentry.rules.secret_search import hide, mask_text, private_key_spans, spellings

__all__ = ["Redactor", "SourceMasker", "hide_literals"]

MIN_REDACT_LENGTH = 4


class Redactor:
    """Masks known secret values in a text. The time does not grow with the number of values."""

    def __init__(self, secrets: Iterable[str]) -> None:
        self._variants: set[str] = set()
        for secret in secrets:
            for piece in {secret, *secret.split("\n")}:
                text = piece.strip()
                if len(text) >= MIN_REDACT_LENGTH:
                    self._variants |= spellings(text)
        lengths: dict[str, set[int]] = {}
        for variant in self._variants:
            lengths.setdefault(variant[:MIN_REDACT_LENGTH], set()).add(len(variant))
        self._lengths = {start: sorted(found, reverse=True) for start, found in lengths.items()}
        columns = ("".join(sorted({start[i] for start in lengths})) for i in range(MIN_REDACT_LENGTH))
        self._start = (
            re.compile("(?=" + "".join(f"[{re.escape(found)}]" for found in columns) + ")") if lengths else None
        )

    def __call__(self, text: str) -> str:
        if self._start is None or not text:
            return text
        spans: list[tuple[int, int]] = []
        position = 0
        for match in self._start.finditer(text):
            start = match.start()
            if start < position:
                continue
            for length in self._lengths.get(text[start : start + MIN_REDACT_LENGTH], ()):  # the longest one first
                if text[start : start + length] in self._variants:
                    position = start + length
                    spans.append((start, position))
                    break
        return hide(text, spans)


_STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)(?:\"|\Z)|'((?:[^']|'')*)(?:'|\Z)")
_KEY_FOLLOWS = re.compile(r"\s*[:=]")
_ONLY_REFERENCES = re.compile(r"(?:\$\{[^\"{}]*\}|[^A-Za-z0-9$])*\Z")
_PLAIN = re.compile(r"(\s*(?:-\s+)*(?:[\w./-]+\s*[:=]\s*)?(?:[|>][+-]?\d?\s*\Z)?)(.*)\Z", re.DOTALL)


def hide_literals(line: str) -> str:
    """The line with every text in quotes masked, or all of its value when there are no quotes.

    Names of settings and plain references (`"${var.name}"`) stay readable.
    """
    spans: list[tuple[int, int]] = []
    for literal in _STRING.finditer(line):
        group = 1 if literal.group(1) is not None else 2
        named = _KEY_FOLLOWS.match(line, literal.end()) is not None
        if literal.group(group) and not named and _ONLY_REFERENCES.match(literal.group(group)) is None:
            spans.append(literal.span(group))
    if not spans and '"' not in line and "'" not in line:
        value = _PLAIN.match(line)
        if value is not None and value.group(2).strip():
            spans.append((value.start(2), value.start(2) + len(value.group(2).rstrip())))
    return hide(line, spans)


class SourceMasker:
    """Source lines as they may be shown."""

    def __init__(
        self,
        redactor: Redactor,
        values: Mapping[str, Mapping[int, set[str]]] | None = None,
        hidden: Mapping[str, set[int]] | None = None,
    ) -> None:
        self._redactor = redactor
        self._values = values or {}
        self._hidden = hidden or {}
        self._keys: dict[str, dict[int, list[tuple[int, int]]]] = {}

    def line(self, file: str, lines: list[str], number: int) -> str:
        """Line `number` of the file, which has these lines."""
        if file not in self._keys:
            self._keys[file] = _key_parts(lines)
        text = lines[number - 1]
        text = hide(text, self._keys[file].get(number, []))
        if number in self._hidden.get(file, ()):
            text = hide_literals(text)
        values = self._values.get(file, {}).get(number)
        if values:
            text = Redactor(values)(text)
        return mask_text(self._redactor(text))


def _key_parts(lines: list[str]) -> dict[int, list[tuple[int, int]]]:
    """What belongs to a private key, by line: `(first, last)` columns."""
    text = "\n".join(lines)
    parts: dict[int, list[tuple[int, int]]] = {}
    spans = private_key_spans(text)
    if not spans:
        return parts
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    for start, end in spans:
        number = bisect_right(starts, start)
        while number <= len(lines) and starts[number - 1] < end:
            first = max(start, starts[number - 1]) - starts[number - 1]
            last = min(end - starts[number - 1], len(lines[number - 1]))
            line = lines[number - 1]
            while first < last and line[first] in " \t\"',|+\\":
                first += 1
            while last > first and line[last - 1] in " \t\"',|+\\\r":
                last -= 1
            if last > first and line[first:last] != "n":
                parts.setdefault(number, []).append((first, last))
            number += 1
    return parts

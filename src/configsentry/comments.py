"""Where the comments of a Terraform or YAML file stand, and what the line after one is.

A text of several lines inside a file (a heredoc, a YAML block text) is kept apart from the code around
it. What looks like a comment there belongs to the text: it can say something about the next line of the
same text, and nothing about the code that follows. Every function here is one pass over the file.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from configsentry.parsers.hcl_text import heredoc_end

__all__ = ["Comment", "comments"]

_HCL = re.compile(
    r"""
    (?P<comment>\#[^\n]*|//[^\n]*)
  | (?P<block>/\*.*?(?:\*/|\Z))
  | <<-?(?P<marker>[^\W\d][\w.-]*)[ \t]*\r?\n
  | (?P<sign>["{}])
    """,
    re.VERBOSE | re.DOTALL,
)
_HCL_TEXT = re.compile(r'\\.|\$\$\{|%%\{|[$%]\{|"|\n', re.DOTALL)
_BLOCK_SIGN = re.compile(r"[|>](?:[1-9][-+]?|[-+][1-9]?)?\Z")
_DASHES = re.compile(r"[ ]*(?:-[ ]+)*")
_YAML_SEPARATOR = re.compile(r"(?:---|\.\.\.)(?:\s|\Z)")
_SEPARATORS = frozenset({"", "---", "..."})
# A quote starts a YAML scalar only at the beginning of a value.
_VALUE_START = frozenset({"", ":", "-", "[", "{", ",", "?"})
_CODE, _QUOTED = 0, -1


@dataclass(frozen=True)
class Comment:
    """A comment, or a line of a text that has the wanted word in it.

    `line` is where it is written and `next_line` the next line of code (inside a text: of that text)
    after it; both count from 1, and `next_line` is 0 when there is none. `text` starts with the
    comment sign, and in a text with the line. `trailing` says that something stands before it.
    `kind` is "line" for `#` and `//`, "block" for `/* */`, "text" inside a text.
    """

    line: int
    next_line: int
    text: str
    trailing: bool
    kind: str


@dataclass
class _Layout:
    """What each line is: the text it belongs to (0: code) and whether there is anything on it to speak of."""

    lines: list[str]
    text_of: list[int]
    counts: list[bool]
    found: list[tuple[int, int, str]]  # (index of the line, column, kind) of the comments

    def next_lines(self) -> list[int]:
        following = [0] * len(self.lines)
        nearest: dict[int, int] = {}
        for index in range(len(self.lines) - 1, -1, -1):
            text = self.text_of[index]
            following[index] = nearest.get(text, 0)
            if self.counts[index]:
                nearest[text] = index + 1
        return following


def comments(text: str, wanted: str, *, yaml: bool = False) -> list[Comment]:
    """The comments with `wanted` in them, and the lines of texts inside the file that have it."""
    if wanted not in text:
        return []
    layout = _yaml_layout(text) if yaml else _hcl_layout(text)
    following = layout.next_lines()
    out: list[Comment] = []
    for index, column, kind in layout.found:
        line = layout.lines[index]
        if wanted in line[column:]:
            out.append(Comment(index + 1, following[index], line[column:], bool(line[:column].strip()), kind))
    for index, line in enumerate(layout.lines):
        if layout.text_of[index] > 0 and wanted in line:
            out.append(Comment(index + 1, following[index], line, False, "text"))
    return sorted(out, key=lambda comment: comment.line)


def _speaks(line: str) -> bool:
    """True for a line of a text that a comment before it can be about."""
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith(("#", "//"))


# --------------------------------------------------------------------------- Terraform


def _hcl_parts(text: str) -> Iterator[tuple[str, int, int]]:
    """`(kind, start, end)` of every comment and of the body of every heredoc."""
    open_: list[str] = []  # '"' for a text, "$" for `${` or `%{` in it, "{" for a brace
    position = 0
    while True:
        in_text = bool(open_) and open_[-1] == '"'
        match = (_HCL_TEXT if in_text else _HCL).search(text, position)
        if match is None:
            return
        position, found = match.end(), match.group()
        if in_text:
            if found in {'"', "\n"}:  # a text ends with its line at the latest, also in a broken file
                open_.pop()
            elif found in {"${", "%{"}:
                open_.append("$")
        elif match["marker"]:
            end = heredoc_end(text, position, match["marker"])
            yield "text", position, end[0] if end else len(text)
            if end is None:
                return
            position = end[1]
        elif found == "}":
            if open_:
                open_.pop()
        elif match["sign"]:
            open_.append(found)
        else:
            yield "block" if match["block"] else "line", match.start(), match.end()


def _hcl_layout(text: str) -> _Layout:
    lines = text.split("\n")
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    text_of = [_CODE] * len(lines)
    found: list[tuple[int, int, str]] = []
    code: list[str] = []  # the file without its comments, to see which lines have code
    index = copied = number = 0
    for kind, start, end in _hcl_parts(text):
        while index + 1 < len(starts) and starts[index + 1] <= start:
            index += 1
        if kind == "text":
            number += 1
            last = index
            while last < len(lines) and starts[last] < end:
                text_of[last] = number
                last += 1
            continue
        code += [text[copied:start], "\n" * text.count("\n", start, end)]
        copied = end
        for offset in range(text.count("\n", start, end) + 1):
            here = index + offset
            found.append((here, start - starts[index] if offset == 0 else 0, kind))
    rest = ("".join(code) + text[copied:]).split("\n")
    counts = [_speaks(line) if text_of[at] else bool(rest[at].strip()) for at, line in enumerate(lines)]
    return _Layout(lines, text_of, counts, found)


# --------------------------------------------------------------------------- YAML


def _yaml_line(line: str, quote: str) -> tuple[int, str]:
    """Where a comment starts on the line (-1: nowhere), and the quote that is open at its end."""
    previous = "x" if quote else ""
    index, size = 0, len(line)
    while index < size:
        char = line[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 1
            elif char == quote:
                if quote == "'" and line[index + 1 : index + 2] == "'":
                    index += 1
                else:
                    quote = ""
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return index, ""
        elif char in "\"'" and previous in _VALUE_START:
            quote, previous = char, char
        elif char in "!&" and previous in _VALUE_START:  # a tag or an anchor before the value
            while index + 1 < size and not line[index + 1].isspace():
                index += 1
        elif not char.isspace():
            previous = char
        index += 1
    return -1, quote


def _block_text_parent(code: str) -> int | None:
    """For a line that ends with `|` or `>`: the indentation its text must exceed."""
    words = code.split()
    if not words or not _BLOCK_SIGN.match(words[-1]):
        return None
    before = [word for word in words[:-1] if word[0] not in "&!"]
    if before and before[-1] not in {"-", "---", "?"} and not before[-1].endswith(":"):
        return None
    prefix = _DASHES.match(code)
    assert prefix is not None
    if before and before[-1] not in {"-", "---"}:
        return prefix.end()  # the column of the key
    return max(code.rfind("-", 0, prefix.end()), prefix.end() - 1 if not before else -1)


def _quoted_until(lines: list[str], start: int, quote: str) -> int:
    """The line on which a quoted text that is open at the end of line `start` ends (-1: never)."""
    for index in range(start + 1, len(lines)):
        if _YAML_SEPARATOR.match(lines[index]):
            return -1
        if quote in lines[index] and _yaml_line(lines[index], quote)[1] != quote:
            return index
    return -1


def _yaml_layout(text: str) -> _Layout:
    lines = text.split("\n")
    text_of = [_CODE] * len(lines)
    counts = [False] * len(lines)
    found: list[tuple[int, int, str]] = []
    index = number = 0
    over_lines = True  # until a quote turns out never to be closed: then it was none
    while index < len(lines):
        line = lines[index]
        column, quote = _yaml_line(line, "")
        code = line if column < 0 else line[:column]
        counts[index] = code.strip() not in _SEPARATORS and not line.startswith("%")
        if column >= 0:
            found.append((index, column, "line"))
        parent = None if quote else _block_text_parent(code.rstrip())
        index += 1
        if parent is not None:
            number += 1
            while index < len(lines):
                line = lines[index]
                if (line.strip() and len(line) - len(line.lstrip(" ")) <= parent) or _YAML_SEPARATOR.match(line):
                    break
                text_of[index], counts[index] = number, _speaks(line)
                index += 1
        elif quote and over_lines:
            last = _quoted_until(lines, index - 1, quote)
            over_lines = last >= 0
            while index <= last:
                text_of[index] = _QUOTED
                index += 1
    return _Layout(lines, text_of, counts, found)

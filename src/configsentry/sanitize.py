"""Neutralise untrusted text before it reaches a terminal, a report or an identifier.

Scanned repositories can be hostile: resource names and values may carry ANSI escape codes,
other control characters or bidirectional-override characters.
"""

from __future__ import annotations

import re
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager

__all__ = ["MASK", "clean", "clean_line", "library_warnings_off", "mask_secret", "yaml_problem"]

MASK = "********"
_WARNINGS_OFF = threading.RLock()


@contextmanager
def library_warnings_off() -> Iterator[None]:
    """Run a third-party parser without letting it print Python warnings.

    A warning of the YAML library quotes the file it is reading as it is, control characters
    included, and Python prints it once per process: more often from worker processes than from
    one. Whatever matters about a file reaches the user as a notice or as an error, in cleaned
    text. `warnings.catch_warnings` changes the filters of the whole process while it is open;
    the lock keeps two scans in two threads from restoring each other's filters.
    """
    with _WARNINGS_OFF, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        yield


_QUOTING = (  # what the YAML library says together with values of the file: `password: *S3cret`
    (re.compile(r'found (duplicate key "[^"]*").*', re.DOTALL), r"\1"),
    (re.compile(r"found undefined alias.*", re.DOTALL), "undefined alias"),
)


def yaml_problem(error: Exception) -> tuple[int | None, str]:
    """Line and reason of an error of the YAML library, without the values it quotes."""
    mark = getattr(error, "problem_mark", None) or getattr(error, "context_mark", None)
    text = str(getattr(error, "problem", None) or getattr(error, "context", None) or error or "invalid YAML")
    for pattern, replacement in _QUOTING:
        text = pattern.sub(replacement, text)
    return (mark.line + 1 if mark is not None else None), clean_line(text, 200)


# Code point ranges that are removed. Written as numbers so that this source file itself
# contains no invisible characters.
_UNSAFE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00, 0x08),  # C0 controls before tab
    (0x0B, 0x0C),  # vertical tab, form feed
    (0x0E, 0x1F),  # rest of C0, including ESC (0x1B)
    (0x7F, 0x9F),  # DEL and C1 controls
    (0x200B, 0x200F),  # zero-width characters, LRM/RLM
    (0x2028, 0x202E),  # line/paragraph separators, bidi embeddings and overrides
    (0x2060, 0x2069),  # word joiner, invisible operators, bidi isolates
    (0xFEFF, 0xFEFF),  # byte order mark / zero-width no-break space
    (0xFFFE, 0xFFFF),  # noncharacters (not allowed in XML)
    (0xE0000, 0xE007F),  # invisible "tag" characters
)
_UNSAFE = re.compile("[" + "".join(f"\\U{lo:08x}-\\U{hi:08x}" for lo, hi in _UNSAFE_RANGES) + "]")
_LINE_BREAKS = re.compile(r"[\r\n\t]+")


def clean(text: str) -> str:
    """Remove control and bidi characters; keep tabs and line breaks."""
    return _UNSAFE.sub("", text)


def clean_line(text: str, limit: int = 0) -> str:
    """Like `clean`, but also folds line breaks and tabs into single spaces (for one-line fields)."""
    folded = _LINE_BREAKS.sub(" ", _UNSAFE.sub("", text)).strip()
    if limit and len(folded) > limit:
        return folded[: limit - 3] + "..."
    return folded


def mask_secret(value: str) -> str:
    """A secret as it may be shown: its first four characters at most, then a fixed mask."""
    text = clean_line(value)
    return f"{text[:4]}{MASK}" if len(text) > 8 else MASK

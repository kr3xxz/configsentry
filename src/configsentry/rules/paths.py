"""Attribute paths used by rules: `a.b`, `a[0]`, `a[*]` and `a["odd.key/with dots"]`.

Stepping through a list without an index visits every element, which is how a Terraform
nested block (`metadata_options.http_tokens`) is addressed.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, NamedTuple

from configsentry.models import is_unknown, join_path

__all__ = ["WILDCARD", "Resolved", "Segment", "parse_path", "resolve_path"]


class _Wildcard:
    __slots__ = ()

    def __repr__(self) -> str:
        return "*"


WILDCARD = _Wildcard()
Segment = str | int | _Wildcard


class Resolved(NamedTuple):
    """A value found at a concrete path. `complete` is False when an Unknown stopped the walk early."""

    path: str
    value: Any
    complete: bool


_TOKEN = re.compile(
    r"""
      (?P<dot>\.)?(?P<name>[^.\[\]]+)
    | \[(?P<index>-?\d+)\]
    | \[(?P<star>\*)\]
    | \["(?P<quoted>(?:[^"\\]|\\.)*)"\]
    """,
    re.VERBOSE,
)
_UNESCAPE = re.compile(r"\\(.)")


@lru_cache(maxsize=8192)
def parse_path(path: str) -> tuple[Segment, ...]:
    """Split a path into segments. Raises ValueError for a malformed path."""
    segments: list[Segment] = []
    position = 0
    while position < len(path):
        match = _TOKEN.match(path, position)
        if match is None or match.end() == position:
            raise ValueError(f"malformed attribute path {path!r}")
        if match.group("name") is not None:
            has_dot = match.group("dot") is not None
            if has_dot == (position == 0):
                raise ValueError(f"malformed attribute path {path!r}")
            segments.append(match.group("name"))
        elif match.group("index") is not None:
            segments.append(int(match.group("index")))
        elif match.group("star") is not None:
            segments.append(WILDCARD)
        else:
            segments.append(_UNESCAPE.sub(r"\1", match.group("quoted")))
        position = match.end()
    return tuple(segments)


def resolve_path(value: Any, path: str | tuple[Segment, ...], base: str = "") -> list[Resolved]:
    """Every value reachable at `path`, with its concrete path. Absent and null values are left out."""
    segments = parse_path(path) if isinstance(path, str) else path
    current = [Resolved(base, value, True)]
    for segment in segments:
        following: list[Resolved] = []
        for item in current:
            node = item.value
            if not item.complete:
                following.append(item)
            elif is_unknown(node):
                following.append(Resolved(item.path, node, False))
            elif isinstance(segment, _Wildcard):
                if isinstance(node, list):
                    following.extend(
                        Resolved(f"{item.path}[{index}]", element, True)
                        for index, element in enumerate(node)
                        if element is not None
                    )
                elif isinstance(node, dict):
                    following.extend(
                        Resolved(join_path(item.path, str(key)), element, True)
                        for key, element in node.items()
                        if element is not None
                    )
            elif isinstance(segment, int):
                if isinstance(node, list) and -len(node) <= segment < len(node) and node[segment] is not None:
                    following.append(Resolved(f"{item.path}[{segment}]", node[segment], True))
            elif isinstance(node, dict):
                if node.get(segment) is not None:
                    following.append(Resolved(join_path(item.path, segment), node[segment], True))
            elif isinstance(node, list):
                for index, element in enumerate(node):
                    if isinstance(element, dict):
                        if element.get(segment) is not None:
                            following.append(
                                Resolved(join_path(f"{item.path}[{index}]", segment), element[segment], True)
                            )
                    elif is_unknown(element):
                        following.append(Resolved(f"{item.path}[{index}]", element, False))
        current = following
    return current

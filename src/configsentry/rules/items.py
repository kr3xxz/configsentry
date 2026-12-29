"""One thing a rule is evaluated against, and what identifies it."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from configsentry.models import Resource

__all__ = ["Item", "Selector", "as_json", "digest", "first_four", "in_order"]


@dataclass
class Item:
    """One thing a rule is evaluated against.

    `path` locates the item inside the resource. `path_map` translates item-relative field names
    that the selector synthesised (for example `cidrs`) back to real attribute paths, so that a
    finding points at the right line. `key` identifies the item in fingerprints. An item that was
    put together from several places says so: `evidence` replaces the evidence a condition would
    give, and `note` is added to the message. `certain` is false for one of several values that an
    attribute can have: whatever is wrong with it is then a question, not a finding.
    """

    value: Any
    path: str = ""
    key: str = ""
    label: str = ""
    path_map: dict[str, str] = field(default_factory=dict)
    evidence: str = ""
    note: str = ""
    certain: bool = True


Selector = Callable[[Resource, Any, tuple[str, ...]], list[Item]]


def as_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=lambda o: "?")


def digest(*parts: Any) -> str:
    return hashlib.sha256(as_json(parts).encode("utf-8")).hexdigest()[:12]


def in_order(value: Any) -> Any:
    """The value with the elements of every list in a fixed order: reordering them changes nothing."""
    if isinstance(value, dict):
        return {str(key): in_order(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((in_order(item) for item in value), key=as_json)
    return value


def first_four(texts: list[str], separator: str = ", ") -> str:
    more = [f"and {len(texts) - 4} more"] if len(texts) > 4 else []
    return separator.join([*texts[:4], *more])

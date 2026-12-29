"""Values of Terraform expressions as Python objects, and how Terraform compares and converts them.

Text, numbers, true/false and null are the Python values. A list, a set and a tuple are a Python
`list`, a map and an object a `dict`, so that rules read them alike. What Terraform tells apart, and
what is not certain about a collection, stands in the two subclasses below: a plain `list` is a
complete tuple, a plain `dict` an object.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable
from typing import Any

from configsentry.models import Unknown, is_unknown

__all__ = [
    "ANY_VALUE",
    "MAX_ITEMS",
    "MAX_TEXT",
    "Items",
    "Map",
    "bounded",
    "contains_error",
    "distinct",
    "entries",
    "equal",
    "gap",
    "identity",
    "is_number",
    "is_open",
    "join_template",
    "kind_of",
    "make_list",
    "make_set",
    "named",
    "one_of",
    "read_number",
    "sure_of",
    "to_bool",
    "to_number",
    "to_text",
    "unify",
    "unknown_position",
    "weigh",
]

# Attributes that hold what somebody wrote or what another project put out. The others describe the
# resource itself: nobody can choose an id, an ARN or the address of a network interface.
ANY_VALUE = frozenset(
    (
        *("body", "content", "data", "insecure_value", "plaintext", "rendered", "response_body", "secret_string"),
        *("input", "output", "outputs", "result", "stderr", "stdout", "value", "values"),
    )
)
MAX_TEXT = 1_000_000  # characters of one computed text
MAX_ITEMS = 100_000  # elements of one computed collection
_MAX_BITS = 512  # what Terraform computes with; a larger number only costs time here
_MAX_DEPTH = 60
_MAX_COMPARED = 200_000  # elements looked at by one comparison
_MAX_OPTIONS = 50
_NUMBER = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\Z")


class Items(list[Any]):
    """A list that is more, or less, than a complete tuple.

    `kind` is "tuple", "list" or "set". `sure` is None when the elements are all there is; otherwise
    it is the number of leading elements whose position is certain, and the list holds an `Unknown`
    for the elements that are not known. One known bad element is then still enough for a finding,
    while a length, or an element further back, is unknown.
    """

    __slots__ = ("kind", "sure")

    def __init__(self, items: Iterable[Any] = (), kind: str = "tuple", sure: int | None = None) -> None:
        super().__init__(items)
        self.kind = kind
        self.sure = sure


class Map(dict[str, Any]):
    """A map. A plain `dict` is an object, which is never equal to a map."""

    __slots__ = ()


def make_list(items: Iterable[Any], kind: str, sure: int | None = None) -> list[Any]:
    """The plainest list that says all of this."""
    return Items(items, kind, sure) if kind != "tuple" or sure is not None else list(items)


def kind_of(value: Any) -> str:
    """The kind of type Terraform gives the value."""
    if isinstance(value, Items):
        return value.kind
    if isinstance(value, list):
        return "tuple"
    if isinstance(value, dict):
        return "map" if isinstance(value, Map) else "object"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, str):
        return "string"
    return "null" if value is None else "number"


def sure_of(value: Any) -> int | None:
    """How many leading elements of a list have a certain position; None when the list is complete."""
    return value.sure if isinstance(value, Items) else None


def is_open(value: Any) -> bool:
    """True for a list that may have other elements than those that are known."""
    return sure_of(value) is not None


def gap(value: Unknown) -> Unknown:
    """The element that stands for "zero or more elements" of an unknown list."""
    return Unknown(f"zero or more elements ({value.reason})", ref=value.ref, seen=value.seen)


def unknown_position(value: list[Any]) -> Unknown:
    """An element of a list at a place that cannot be told."""
    refs = {item.ref for item in value if isinstance(item, Unknown) and item.ref}
    known = tuple(item for item in value if not is_unknown(item))
    ref = refs.pop() if len(refs) == 1 else None
    return Unknown("position in a list that is not completely known", ref=ref, seen=known)


def is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def read_number(text: str) -> Any:
    """A number as it is written, or Unknown when it is too large to compute with."""
    if len(text) <= 400:
        number = float(text) if any(mark in text for mark in ".eE") else int(text)
        if isinstance(number, float) and number.is_integer() and abs(number) < 2**53:
            return number if "." in text else int(number)
        return bounded(number)
    return Unknown("number is too large to compute with")


def bounded(value: Any) -> Any:
    """The value itself, or Unknown when it is larger than a configuration can sensibly need.

    A few lines can double a text or square a number again and again.
    """
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT else Unknown("text is too long to compute with")
    if isinstance(value, list | dict):
        return value if len(value) <= MAX_ITEMS else Unknown("collection is too large to compute with")
    if isinstance(value, float) and not math.isfinite(value):
        return Unknown("number is too large to compute with")
    if isinstance(value, int) and value.bit_length() > _MAX_BITS:
        return Unknown("number is too large to compute with")
    return value


# --------------------------------------------------------------------------- conversion


def to_text(value: Any) -> str | None:
    """The value as text, the way Terraform converts it; None when it cannot be converted."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else repr(value)
    return None


def to_number(value: Any) -> int | float | None:
    if is_number(value):
        return value
    if isinstance(value, str) and _NUMBER.match(value):
        number = read_number(value)
        if is_number(number):
            return int(number) if float(number).is_integer() else number
    return None


def to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return {"true": True, "1": True, "false": False, "0": False}.get(value)
    return None


def unify(items: list[Any]) -> list[Any]:
    """Elements of one list have one type: texts, numbers and truth values together become texts."""
    kinds = {kind_of(item) for item in items if item is not None and not is_unknown(item)}
    if "string" in kinds and kinds <= {"string", "number", "bool"}:
        return [item if item is None or is_unknown(item) else to_text(item) for item in items]
    return items


# --------------------------------------------------------------------------- comparison


def equal(left: Any, right: Any) -> bool | None:
    """`left == right` in Terraform, or None when it depends on something unknown.

    Values of different types are never equal, and nothing is converted: `[]` is a tuple and never
    equal to a variable of the type list.
    """
    return _equal(left, right, 0, [_MAX_COMPARED])


def _equal(left: Any, right: Any, depth: int, left_over: list[int]) -> bool | None:
    left_over[0] -= 1
    if left_over[0] < 0 or depth > _MAX_DEPTH:
        return None
    if isinstance(left, Unknown) or isinstance(right, Unknown):
        unknown, other = (left, right) if isinstance(left, Unknown) else (right, left)
        if unknown.options is not None:
            answers = {_equal(option, other, depth + 1, left_over) for option in unknown.options}
            return answers.pop() if len(answers) == 1 else None
        return False if isinstance(other, str) and not unknown.could_equal(other) else None
    if left is None or right is None:
        return left is None and right is None
    if kind_of(left) != kind_of(right):
        return False
    if not isinstance(left, list | dict):
        return bool(left == right)
    if is_open(left) or is_open(right):
        return None
    if len(left) != len(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        pairs = [(value, right[key]) for key, value in left.items()]
    else:
        pairs = list(zip(left, right, strict=True))
    result: bool | None = True
    for one, other in pairs:
        same = _equal(one, other, depth + 1, left_over)
        if same is False:
            return False
        if same is None:
            result = None
    return result


def identity(value: Any) -> str | None:
    """A text that two values share only when they are the same value; None when nobody can tell."""
    parts: list[str] = []

    def visit(item: Any, depth: int) -> bool:
        if depth > 20 or len(parts) > 5_000 or is_open(item):
            return False
        if isinstance(item, Unknown):
            parts.append(f"<{item.origin}>")
            return item.origin is not None
        if isinstance(item, list | dict):
            pairs = sorted(item.items()) if isinstance(item, dict) else list(enumerate(item))
            parts.append(f"{len(pairs)}{{" if isinstance(item, dict) else f"{len(pairs)}[")
            for key, inner in pairs:
                if isinstance(item, dict):
                    parts.append(repr(key))
                if not visit(inner, depth + 1):
                    return False
            return True
        parts.append(repr(item))
        return True

    return _shortened(" ".join(parts)) if visit(value, 0) else None


def _shortened(text: str) -> str:
    return text if len(text) <= 300 else hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def named(value: Any, origin: str | None, every: bool = False) -> Any:
    """The value with a note of where it comes from, unless it is known or says so itself."""
    if not isinstance(value, Unknown) or value.error or (origin is None and not every):
        return value
    return value.but(origin=value.origin or origin, every=value.every or every)


def one_of(values: Iterable[Any], reason: str) -> Any:
    """One of several values, nobody knows which: the value itself when they are all the same."""
    options: list[Any] = []
    for value in values:
        for option in value.options if isinstance(value, Unknown) and value.options is not None else (value,):
            if not any(option is known or equal(option, known) or _same_source(option, known) for known in options):
                options.append(option)
        if len(options) > _MAX_OPTIONS:
            return Unknown(reason, seen=tuple(options))
    if len(options) == 1:
        return options[0]
    refs = {option.ref if isinstance(option, Unknown) else None for option in options}
    return Unknown(reason, ref=refs.pop() if len(refs) == 1 else None, options=tuple(options))


def _same_source(one: Any, other: Any) -> bool:
    """Two unknown values that are the same attribute of the same resource, or come from the same place."""
    if not isinstance(one, Unknown) or not isinstance(other, Unknown):
        return False
    if one.origin is not None and one.origin == other.origin:
        return True
    return one.ref is not None and (one.ref, one.reason, one.parts) == (other.ref, other.reason, other.parts)


def distinct(items: Iterable[Any]) -> tuple[list[Any], int | None]:
    """The different elements, and how many leading ones are certain (None: all of them).

    An unknown element may be equal to another one, so nothing behind it has a certain position.
    """
    out: list[Any] = []
    simple: set[tuple[str, Any]] = set()
    others: list[Any] = []
    sure: int | None = None
    for item in items:
        if is_unknown(item):
            sure = len(out) if sure is None else sure
        elif isinstance(item, list | dict):
            if any(equal(item, other) for other in others):
                continue
            others.append(item)
            if len(others) > 500:
                return out, 0
        else:
            token = (kind_of(item), item)
            if token in simple:
                continue
            simple.add(token)
        out.append(item)
    return out, sure


def make_set(items: Iterable[Any]) -> Any:
    """A set: every element once; texts and numbers in their order, which is how Terraform reads it."""
    out, sure = distinct(items)
    kinds = {kind_of(item) for item in out if not is_unknown(item)}
    if sure is None and len(kinds) <= 1 and kinds <= {"string", "number", "bool"}:
        return Items(sorted(out), "set")
    return Items(out, "set", None if len(out) < 2 and sure is None else 0)


def entries(collection: Any) -> list[tuple[Any, Any]]:
    """`(key, value)` pairs in the order in which `for`, `for_each` and `dynamic` read a collection."""
    if isinstance(collection, dict):
        return sorted(collection.items())
    if kind_of(collection) == "set":
        return [(item, item) for item in collection]
    known = sure_of(collection)
    sure = len(collection) if known is None else known
    behind = Unknown("position in a list that is not completely known")
    return [(index if index < sure else behind, item) for index, item in enumerate(collection)]


def contains_error(value: Any, budget: int = 20_000) -> bool:
    """True when an expression that gave this value would fail in Terraform: an error anywhere in it."""
    pending = [value]
    while pending and budget > 0:
        budget -= 1
        current = pending.pop()
        if isinstance(current, Unknown):
            if current.error:
                return True
        elif isinstance(current, dict):
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return False


def weigh(value: Any) -> int:
    """How many values this is when it is written out; what is used twice counts twice.

    Every step after the evaluation walks through values in full. A few lines can describe one that
    is small in memory and has no end when written out (`a1 = [a0, a0]`, `a2 = [a1, a1]`, ...).
    """
    known: dict[int, int] = {}

    def visit(item: Any, depth: int) -> int:
        if isinstance(item, str):
            return 1 + len(item) // 1000
        if isinstance(item, dict):
            inside: Iterable[Any] = item.values()
        elif isinstance(item, list | tuple):
            inside = item
        elif isinstance(item, Unknown):
            inside = (item.partial, item.options, item.seen, item.parts)
        else:
            return 1
        if id(item) not in known:
            known[id(item)] = MAX_ITEMS + 1 if depth > 200 else 1 + sum(visit(part, depth + 1) for part in inside)
        return known[id(item)]

    return visit(value, 0)


# --------------------------------------------------------------------------- templates


def join_template(parts: list[Any]) -> Any:
    """Concatenate template pieces; a template that is one interpolation returns its value as it is."""
    if len(parts) == 1 and not isinstance(parts[0], str):
        return parts[0]
    gaps = [part for part in parts if isinstance(part, Unknown)]
    choice = next((gap for gap in gaps if gap.options is not None), None)
    if choice is not None:
        # One of several texts. What two gaps can be is not told apart: they may belong together.
        same = [gap for gap in gaps if gap is choice or (gap.origin is not None and gap.origin == choice.origin)]
        texts = [None if is_unknown(option) else to_text(option) for option in choice.options or ()]
        if None not in texts and not any(gap.options is not None and gap not in same for gap in gaps):
            ways = [join_template([text if part in same else part for part in parts]) for text in texts]
            found = one_of(ways, choice.reason)
            if not isinstance(found, Unknown) or found.options is not None or found.parts is not None:
                return named(found, _origin_of_text(parts), choice.every)
    pieces: list[str | None] = []
    refs: list[str] = []
    seen: list[Any] = []
    reason, error, size = "", False, 0
    for part in parts:
        text = None if is_unknown(part) else to_text(part)
        if text is None:
            if is_unknown(part):
                reason = reason or part.reason
                error = error or part.error
                seen.extend(part.seen)
                if part.ref:
                    refs.append(part.ref)
            else:
                reason, error = reason or "a value that is no text is interpolated", True
            pieces.append(None)
            continue
        size += len(text)
        if size > MAX_TEXT:
            return Unknown("text is too long to compute with")
        if pieces and pieces[-1] is not None:
            pieces[-1] += text
        else:
            pieces.append(text)
    if None not in pieces:
        return "".join(piece or "" for piece in pieces)
    return Unknown(
        f"string depends on an unknown value ({reason})",
        parts=tuple(pieces),
        ref=refs[0] if len(refs) == 1 else None,
        error=error,
        seen=tuple(seen),
        every=any(part.every for part in gaps),
        origin=_origin_of_text(parts),
    )


def _origin_of_text(parts: list[Any]) -> str | None:
    """Where a text comes from that was put together: its fixed pieces and the origins of the others."""
    merged: list[Any] = []
    for part in parts:
        if isinstance(part, Unknown):
            if part.origin is None:
                return None
            merged.append(part)
        elif merged and isinstance(merged[-1], str):
            merged[-1] += to_text(part) or ""
        else:
            merged.append(to_text(part) or "")
    return _shortened(" ".join(f"<{p.origin}>" if isinstance(p, Unknown) else repr(p) for p in merged if p != ""))

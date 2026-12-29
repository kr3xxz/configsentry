"""What is certain about a text of which only pieces are known.

An interpolated text such as `"arn:aws:iam::${var.account}:role/app"` is kept as its fixed pieces with
a gap for each part that is not known (`Unknown.parts`). A gap can hold any text, also none. So the
whole text is not known, and yet it can be certain that a pattern occurs in it, or that it cannot.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Callable, Iterable
from functools import lru_cache
from typing import Any

from configsentry.cidr import Network, cover, covered, parse_network
from configsentry.models import Unknown

__all__ = ["Parts", "at_most", "covers", "found_in", "most_addresses", "with_gaps"]

Parts = tuple[str | None, ...]

MAX_CHARACTERS = 1_000  # of fixed text that a pattern is followed through; a longer text stays unknown
MAX_STATES = 400  # of a pattern; one with more of them stays undecided


def with_gaps(parts: Parts) -> str:
    """The text as it is shown: `arn:${...}:iam::aws:policy/AdministratorAccess`."""
    return "".join("${...}" if part is None else part for part in parts)


# --------------------------------------------------------------------------- patterns


class _TooComplex(Exception):
    """A pattern that is not followed: too large, or with a construct that has no states."""


_CATEGORIES = {
    "CATEGORY_DIGIT": re.compile(r"\d"),
    "CATEGORY_NOT_DIGIT": re.compile(r"\D"),
    "CATEGORY_SPACE": re.compile(r"\s"),
    "CATEGORY_NOT_SPACE": re.compile(r"\S"),
    "CATEGORY_WORD": re.compile(r"\w"),
    "CATEGORY_NOT_WORD": re.compile(r"\W"),
}
_ALWAYS, _AT_START, _AT_END = 0, 1, 2
_POSITIONS = {
    "AT_BEGINNING": _AT_START,
    "AT_BEGINNING_STRING": _AT_START,
    "AT_END": _AT_END,
    "AT_END_STRING": _AT_END,
}
Takes = Callable[[str], bool]


def _one_of(items: Iterable[tuple[Any, Any]], ignore_case: bool) -> Takes:
    """The test for one character of a class such as `[^a-z0-9_]`."""
    ranges: list[tuple[int, int]] = []
    categories: list[re.Pattern[str]] = []
    negated = False
    for operator, value in items:
        name = str(operator)
        if name == "NEGATE":
            negated = True
        elif name == "LITERAL":
            ranges.append((value, value))
        elif name == "RANGE":
            ranges.append(value)
        elif name == "CATEGORY" and str(value) in _CATEGORIES:
            categories.append(_CATEGORIES[str(value)])
        else:
            raise _TooComplex

    def takes(character: str) -> bool:
        spellings = {character, character.lower(), character.upper()} if ignore_case else {character}
        hit = any(
            any(low <= ord(one) <= high for low, high in ranges) or any(c.match(one) for c in categories)
            for one in spellings
            if len(one) == 1
        )
        return hit != negated

    return takes


class _Machine:
    """A pattern as states. Each state takes one character, or leads on without taking any.

    It is built from the end to the start: every part is given the state that follows it.
    """

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.takes: list[tuple[Takes, int] | None] = []
        self.free: list[list[tuple[int, int]]] = []  # steps without a character: (where, next state)
        self.exact = not pattern.flags & re.MULTILINE  # False: the states allow more than the pattern does
        self.any_line = bool(pattern.flags & re.MULTILINE)
        self.dot_all = bool(pattern.flags & re.DOTALL)
        # The parser of the `re` module: the pattern is one that `re` has compiled.
        tree = importlib.import_module("re._parser").parse(pattern.pattern, pattern.flags)
        self.end = self._state()
        self.start = self._sequence(tree, self.end, bool(pattern.flags & re.IGNORECASE))

    def _state(self, takes: tuple[Takes, int] | None = None, free: Iterable[tuple[int, int]] = ()) -> int:
        if len(self.takes) >= MAX_STATES:
            raise _TooComplex
        self.takes.append(takes)
        self.free.append(list(free))
        return len(self.takes) - 1

    def _sequence(self, items: Any, following: int, ignore_case: bool) -> int:
        for operator, value in reversed(list(items)):
            following = self._part(str(operator), value, following, ignore_case)
        return following

    def _part(self, name: str, value: Any, following: int, ignore_case: bool) -> int:
        if name in {"LITERAL", "NOT_LITERAL"}:
            items: list[tuple[Any, Any]] = [("LITERAL", value)]
            if name == "NOT_LITERAL":
                items.append(("NEGATE", None))
            return self._state((_one_of(items, ignore_case), following))
        if name == "IN":
            return self._state((_one_of(value, ignore_case), following))
        if name == "ANY":
            return self._state((lambda character: self.dot_all or character != "\n", following))
        if name == "BRANCH":
            return self._state(free=[(_ALWAYS, self._sequence(way, following, ignore_case)) for way in value[1]])
        if name == "SUBPATTERN":
            _, added, removed, inner = value
            if added & re.IGNORECASE:
                ignore_case = True
            elif removed & re.IGNORECASE:
                ignore_case = False
            return self._sequence(inner, following, ignore_case)
        if name in {"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"}:
            self.exact = self.exact and name != "POSSESSIVE_REPEAT"
            least, most, inner = value
            return self._repeat(least, most, inner, following, ignore_case)
        if name == "ATOMIC_GROUP":
            self.exact = False
            return self._sequence(value, following, ignore_case)
        if name == "AT":
            where = _POSITIONS.get(str(value))
            self.exact = self.exact and where is not None
            return self._state(free=[(_ALWAYS if where is None or self.any_line else where, following)])
        if name in {"ASSERT", "ASSERT_NOT"}:  # what stands around it may allow it
            self.exact = False
            return following
        raise _TooComplex

    def _repeat(self, least: int, most: Any, inner: Any, following: int, ignore_case: bool) -> int:
        if str(most) == "MAXREPEAT":
            current = self._state(free=[(_ALWAYS, following)])
            self.free[current].append((_ALWAYS, self._sequence(inner, current, ignore_case)))
        else:
            current = following
            for _ in range(most - least):
                current = self._state(
                    free=[(_ALWAYS, following), (_ALWAYS, self._sequence(inner, current, ignore_case))]
                )
        for _ in range(least):
            current = self._sequence(inner, current, ignore_case)
        return current

    def closure(self, states: Iterable[int], at_start: bool, at_end: bool) -> set[int]:
        """The states and all that are reached from them without taking a character."""
        allowed = {_ALWAYS: True, _AT_START: at_start, _AT_END: at_end}
        found = set(states)
        pending = list(found)
        while pending:
            for where, target in self.free[pending.pop()]:
                if allowed[where] and target not in found:
                    found.add(target)
                    pending.append(target)
        return found

    def after(self, states: Iterable[int], character: str | None) -> set[int]:
        """The states behind one character, or behind any one character (None)."""
        steps = (self.takes[state] for state in states)
        return {step[1] for step in steps if step is not None and (character is None or step[0](character))}


@lru_cache(maxsize=256)
def _machine(pattern: re.Pattern[str]) -> _Machine | None:
    try:
        return _Machine(pattern)
    except (_TooComplex, ImportError, AttributeError, TypeError, ValueError, RecursionError):
        return None  # also when a later Python has another parser: then nothing is certain


def _ends_at(tokens: list[str | None]) -> list[bool]:
    """For every position whether nothing has to follow it, except one line break (as `$` reads it)."""
    possible = [True] * (len(tokens) + 1)
    rest = ""
    for position in range(len(tokens) - 1, -1, -1):
        rest = (tokens[position] or "") + rest if len(rest) < 2 else rest
        possible[position] = rest in {"", "\n"}
    return possible


def found_in(pattern: re.Pattern[str], parts: Parts) -> bool | None:
    """Whether the pattern occurs in the text: certainly, certainly not, or (None) nobody can tell.

    Two walks at once. `maybe` goes through a gap as if it held whatever is needed: what it does not
    find cannot be there. `surely` stays inside one fixed piece: what it finds is there whatever
    stands in the gaps.
    """
    if sum(len(part or "") for part in parts) > MAX_CHARACTERS:
        return None
    machine = _machine(pattern)
    if machine is None:
        return None
    tokens: list[str | None] = [one for part in parts for one in ([None] if part is None else list(part))]
    may_end = _ends_at(tokens)
    last_gap = max((position for position, token in enumerate(tokens) if token is None), default=-1)
    may_start = True  # nothing but gaps so far, and each of them may be empty
    maybe = machine.closure({machine.start}, True, may_end[0])
    surely = machine.closure({machine.start}, not tokens or tokens[0] is not None, may_end[0] and last_gap < 0)
    possible = machine.end in maybe
    for position, token in enumerate(tokens):
        if machine.exact and machine.end in surely:
            return True
        ends_here = may_end[position + 1]
        if token is None:
            surely = set()
            while True:
                wider = machine.closure(maybe | machine.after(maybe, None) | {machine.start}, may_start, ends_here)
                if wider == maybe:
                    break
                maybe = wider
        else:
            may_start = False
            surely = machine.after(surely, token)
            maybe = machine.closure(machine.after(maybe, token) | {machine.start}, False, ends_here)
        surely = machine.closure(surely | {machine.start}, False, ends_here and position >= last_gap)
        possible = possible or machine.end in maybe
    if machine.exact and machine.end in surely:
        return True
    return None if possible else False


# --------------------------------------------------------------------------- address ranges

_FIRST_BITS = {32: re.compile(r"\s*(\d{1,3})\."), 128: re.compile(r"\s*([0-9a-fA-F]{1,4}):")}


def most_addresses(parts: Parts, bits: int) -> int:
    """How many addresses the text can stand for at most, as a range of IPv4 (32 bits) or IPv6 (128).

    Terraform refuses a range with bits set behind its prefix, so `10.0.0.0/${var.size}` is no larger
    than 10.0.0.0/7.
    """
    fixed = "".join(part or "" for part in parts)
    if re.fullmatch(r"[0-9a-fA-F.:/\s]*", fixed) is None or fixed.count("/") > 1:
        return 0
    if (":" in fixed and bits == 32) or ("." in fixed and ":" not in fixed and bits == 128):
        return 0
    shortest = 0  # the prefix length has at least this many bits
    if "/" in fixed:
        behind = with_gaps(parts).split("/")[1]
        digits = behind.split("$")[0].strip()
        if not digits.isdigit() and (digits or "$" not in behind):
            return 0
        shortest = int(digits or 0)
    first = _FIRST_BITS[bits].match(parts[0]) if parts and parts[0] else None
    if first is not None:
        width, number = (8, int(first.group(1))) if bits == 32 else (16, int(first.group(1), 16))
        if number >= 1 << width:
            return 0
        if number:
            shortest = max(shortest, width - ((number & -number).bit_length() - 1))
    return 1 << (bits - shortest) if shortest <= bits else 0


def at_most(value: Any, target: Network) -> int:
    """How many addresses of the target a value adds at most."""
    if not isinstance(value, Unknown):
        network = parse_network(value)
        return covered([network], target) if network is not None else 0
    if value.options:
        return max(at_most(option, target) for option in value.options)
    if value.parts is not None:
        return min(target.num_addresses, most_addresses(value.parts, target.max_prefixlen))
    return target.num_addresses


def covers(values: list[Any], target: Network) -> tuple[bool | None, int]:
    """Whether the ranges together contain the target: certainly, certainly not, or (None) nobody can tell.

    A value that is not known could be the missing range, when it can be large enough to close the
    gap. The number is then the position of the first such value.
    """
    networks = [network for network in map(parse_network, values) if network is not None]
    if cover(networks, target):
        return True, -1
    sizes = {index: at_most(value, target) for index, value in enumerate(values) if isinstance(value, Unknown)}
    if sizes and sum(sizes.values()) >= target.num_addresses - covered(networks, target):
        return None, next(index for index, size in sizes.items() if size)
    return False, -1

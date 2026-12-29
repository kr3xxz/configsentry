"""Declarative rule format: JSON schema, compiler and three-valued evaluator.

A YAML rule states the violation in `fail_when`. Every condition evaluates to TRUE, FALSE or
UNKNOWN; TRUE becomes a failing finding, UNKNOWN a "needs review" finding.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from jsonschema import Draft202012Validator

from configsentry.cidr import Network, cover, parse_network
from configsentry.models import SEVERITIES, Match, MaybeBlock, Resource, Rule, Severity, Unknown
from configsentry.rules.items import Item
from configsentry.rules.partial import at_most, covers, found_in, with_gaps
from configsentry.rules.paths import WILDCARD, Resolved, Segment, parse_path, resolve_path
from configsentry.rules.selectors import SELECTOR_USE, SELECTORS, TYPE_ALIASES
from configsentry.sanitize import clean_line

__all__ = [
    "CATEGORIES",
    "RULE_SCHEMA",
    "WILDCARD",
    "Resolved",
    "RuleLoadError",
    "Tri",
    "as_bool",
    "as_number",
    "as_text",
    "check_condition",
    "compile_rule",
    "parse_path",
    "render_value",
    "resolve_path",
]

CATEGORIES = (
    "Network Exposure",
    "Encryption",
    "Identity & Access",
    "Logging & Monitoring",
    "Data Protection/Backup",
    "Secrets",
    "Workload Hardening",
    "Supply Chain",
    "Availability/Hygiene",
)

_STRING = {"type": "string", "minLength": 1}
RULE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ConfigSentry declarative rule",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "id",
        "title",
        "severity",
        "category",
        "source",
        "resource_types",
        "description",
        "rationale",
        "remediation",
        "fix_snippet",
        "references",
        "fail_when",
    ],
    "properties": {
        "id": {"type": "string", "pattern": r"^CS-[A-Z0-9]+-\d{3}$"},
        "title": {"type": "string", "minLength": 1, "maxLength": 80},
        "severity": {"enum": [s.value for s in SEVERITIES]},
        "category": {"enum": list(CATEGORIES)},
        "source": {"enum": ["terraform", "kubernetes"]},
        "resource_types": {"type": "array", "minItems": 1, "items": _STRING},
        "description": _STRING,
        "rationale": _STRING,
        "remediation": _STRING,
        "fix_snippet": _STRING,
        "references": {"type": "array", "minItems": 1, "items": _STRING},
        "for_each": _STRING,
        "fail_when": {"type": "object", "minProperties": 1},
        "unless": {"type": "object", "minProperties": 1},
        "each": {"type": "boolean"},
        "message": _STRING,
        "locate": _STRING,
    },
}
_VALIDATOR = Draft202012Validator(RULE_SCHEMA)


class RuleLoadError(Exception):
    """A rule definition is invalid. The message names the file it came from."""


class Tri(IntEnum):
    """Three-valued truth. `all` is the minimum, `any` the maximum."""

    FALSE = 0
    UNKNOWN = 1
    TRUE = 2


def _tri(flag: bool) -> Tri:
    return Tri.TRUE if flag else Tri.FALSE


def _negate(value: Tri) -> Tri:
    return Tri(2 - value)


class _Missing:
    def __repr__(self) -> str:
        return "<not set>"


MISSING = _Missing()


@dataclass(frozen=True)
class Note:
    """A hit that carries a ready-made explanation instead of a value."""

    text: str


@dataclass(frozen=True)
class Hit:
    """Where a condition matched: an item-relative (or, if `absolute`, resource-relative) path."""

    path: str
    value: Any
    absolute: bool = False
    wanted: str = ""


@dataclass(frozen=True)
class Outcome:
    """Result of a condition. `weak` marks an UNKNOWN that rests on nothing known at all.

    An `all` whose every part is unknown says nothing about the resource (a templated rule whose
    ports and sources all come from variables, for example). Such a result is still UNKNOWN for
    the logic around it, but on its own it is not worth a "needs review" finding.
    """

    tri: Tri
    hits: tuple[Hit, ...] = ()
    weak: bool = False


@dataclass(frozen=True)
class Scope:
    """What a condition is evaluated against."""

    value: Any
    resource: Resource | None = None
    ctx: Any = None


Evaluator = Callable[[Scope], Outcome]
_FALSE = Outcome(Tri.FALSE)

# --------------------------------------------------------------------------- value comparison

_TRUE_WORDS = frozenset({"true", "yes", "on", "y", "1"})
_FALSE_WORDS = frozenset({"false", "no", "off", "n", "0"})


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    return None


def as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def as_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else repr(value)
    return None


def _equal(value: Any, operand: Any, ignore_case: bool) -> bool:
    if isinstance(operand, bool):
        return as_bool(value) is operand
    if isinstance(operand, int | float):
        number = as_number(value)
        return number is not None and number == operand
    text = as_text(value)
    if text is None:
        return False
    return text.lower() == operand.lower() if ignore_case else bool(text == operand)


# --------------------------------------------------------------------------- tests of a value

Judge = Callable[[Any], Tri]  # one value that is no list -> does it match?
Test = Callable[[Any], tuple[Tri, str, Any]]  # value -> (result, path suffix, evidence value)


def _agreed(answers: Iterable[Tri]) -> Tri:
    """The answer for a value that is one of several: certain only when it is the same for all."""
    found = set(answers)
    return found.pop() if len(found) == 1 else Tri.UNKNOWN


def _judge(known: Callable[[Any], bool], partly: Callable[[Unknown], Tri]) -> Judge:
    """The question about one value. `known` answers it for what is in the files, `partly` for the rest."""

    def judge(value: Any) -> Tri:
        if not isinstance(value, Unknown):
            return _tri(known(value))
        if value.options:
            return _agreed(Tri.FALSE if option is None else judge(option) for option in value.options)
        return partly(value)

    return judge


def _each_element(judge: Judge) -> Test:
    """A test of a value, or of the elements of a list: one that matches is enough, and it is shown."""

    def test(value: Any) -> tuple[Tri, str, Any]:
        if not isinstance(value, list):
            return judge(value), "", value
        unknown: tuple[str, Any] | None = None
        for index, element in enumerate(value):
            answer = judge(element)
            if answer is Tri.TRUE:
                return Tri.TRUE, f"[{index}]", element
            if answer is Tri.UNKNOWN and unknown is None:
                unknown = (f"[{index}]", element)
        return (Tri.UNKNOWN, *unknown) if unknown else (Tri.FALSE, "", value)

    return test


def _negated(test: Test) -> Test:
    def negated(value: Any) -> tuple[Tri, str, Any]:
        return _negate(test(value)[0]), "", value

    return negated


def _for_each_option(test: Test, absent: Tri) -> Test:
    """The test of a value that may be one of several. `absent` is the answer where it may be null."""

    def tested(value: Any) -> tuple[Tri, str, Any]:
        if not isinstance(value, Unknown) or not value.options:
            return test(value)
        answers = [(absent, "", MISSING) if option is None else tested(option) for option in value.options]
        if len({answer[0] for answer in answers}) > 1:
            return Tri.UNKNOWN, "", value
        return next((answer for answer in answers if answer[2] is not MISSING), answers[0])

    return tested


def _test_equals(operands: list[Any], ignore_case: bool) -> Test:
    texts = [as_text(operand) or "" for operand in operands]

    def known(value: Any) -> bool:
        return any(_equal(value, operand, ignore_case) for operand in operands)

    def partly(value: Unknown) -> Tri:
        return Tri.UNKNOWN if any(value.could_equal(text, ignore_case) for text in texts) else Tri.FALSE

    judge = _judge(known, partly)
    return lambda value: (judge(value), "", value)


def _test_contains(operand: Any, ignore_case: bool) -> Test:
    """A list has the element, a map has the key, or a text has the piece."""
    elements = _each_element(lambda value: _test_equals([operand], ignore_case)(value)[0])
    needle = as_text(operand) or ""

    def inside(text: str) -> bool:
        return needle.lower() in text.lower() if ignore_case else needle in text

    def test(value: Any) -> tuple[Tri, str, Any]:
        if isinstance(value, list):
            return elements(value)
        if isinstance(value, dict):
            return _tri(str(operand) in value), "", operand
        if isinstance(value, Unknown):
            return (Tri.TRUE if any(map(inside, filter(None, value.parts or ()))) else Tri.UNKNOWN), "", value
        text = as_text(value)
        return _tri(text is not None and inside(text)), "", value

    return test


_CERTAIN = {True: Tri.TRUE, False: Tri.FALSE, None: Tri.UNKNOWN}


def _test_regex(pattern: re.Pattern[str]) -> Test:
    def known(value: Any) -> bool:
        text = as_text(value)
        return text is not None and pattern.search(text) is not None

    def partly(value: Unknown) -> Tri:
        return Tri.UNKNOWN if value.parts is None else _CERTAIN[found_in(pattern, value.parts)]

    return _each_element(_judge(known, partly))


def _test_compare(operator: str, operand: float) -> Test:
    compare: Callable[[float, float], bool] = {
        "gt": lambda a, b: a > b,
        "gte": lambda a, b: a >= b,
        "lt": lambda a, b: a < b,
        "lte": lambda a, b: a <= b,
    }[operator]

    def known(value: Any) -> bool:
        number = as_number(value)
        return number is not None and compare(number, operand)

    judge = _judge(known, lambda value: Tri.UNKNOWN)
    return lambda value: (judge(value), "", value)


def _test_cidr(targets: list[Network]) -> Test:
    """One range of the list contains a target. The finding points at that range."""

    def known(value: Any) -> bool:
        network = parse_network(value)
        return network is not None and any(cover([network], target) for target in targets)

    def partly(value: Unknown) -> Tri:
        return Tri.UNKNOWN if any(at_most(value, target) >= target.num_addresses for target in targets) else Tri.FALSE

    return _each_element(_judge(known, partly))


def _test_cidr_union(targets: list[Network]) -> Test:
    """The ranges of the list contain a target together, though perhaps none does alone."""

    def test(value: Any) -> tuple[Tri, str, Any]:
        elements = value if isinstance(value, list) else [value]
        answers = [covers(elements, target) for target in targets]
        if any(answer is True for answer, _ in answers):
            return Tri.TRUE, "", value
        index = next((index for answer, index in answers if answer is None), None)
        if index is None:
            return Tri.FALSE, "", value
        return Tri.UNKNOWN, f"[{index}]" if isinstance(value, list) else "", elements[index]

    return test


class _Computed:
    """Stands in for a value that is another resource's computed attribute (`if_computed: safe`)."""

    def __repr__(self) -> str:
        return "<computed>"


_COMPUTED = _Computed()


def _without_computed(value: Any) -> Any:
    """The value with every bare reference replaced by something that never matches.

    A reference inside a text is not one: `"arn:${data.aws_partition.current.partition}:iam::aws:..."`
    is a text of which most is known.
    """
    if isinstance(value, list):
        return [_without_computed(element) for element in value]
    if not isinstance(value, Unknown):
        return value
    if value.options:
        return value.but(options=tuple(_without_computed(option) for option in value.options))
    return _COMPUTED if value.ref and value.parts is None else value


# --------------------------------------------------------------------------- condition compiler

_LEAF_OPERATORS = (
    "equals",
    "not_equals",
    "in",
    "not_in",
    "exists",
    "missing",
    "contains",
    "regex",
    "not_regex",
    "gt",
    "gte",
    "lt",
    "lte",
    "cidr_contains_any",
    "cidr_covers_any",
)
_NEGATED_OPERATORS = frozenset({"not_equals", "not_in", "not_regex", "exists", "missing"})
_TEXT_OPERATORS = frozenset({"equals", "not_equals", "in", "not_in", "contains", "regex", "not_regex"})
_TESTS_OF_A_VALUE = frozenset(_LEAF_OPERATORS) - {"exists", "missing"}
_OPTIONS = {  # option -> the operators it says something about
    "if_missing": _TESTS_OF_A_VALUE,
    "ignore_case": _TEXT_OPERATORS,
    "quantifier": _TESTS_OF_A_VALUE,
    "if_computed": frozenset(_LEAF_OPERATORS),
}
_ABSENT = {"safe": Tri.FALSE, "unsafe": Tri.TRUE, "unknown": Tri.UNKNOWN}
_ONE_VALUE = (str, bool, int, float)


def _fail(where: str, problem: str) -> RuleLoadError:
    return RuleLoadError(f"{where}: {problem}")


def _path(text: Any, where: str) -> tuple[bool, tuple[Segment, ...]]:
    if not isinstance(text, str) or not text:
        raise _fail(where, "a path must be a non-empty string")
    absolute = text.startswith("$.")
    try:
        segments = parse_path(text[2:] if absolute else text)
    except ValueError as exc:
        raise _fail(where, str(exc)) from exc
    if not segments or segments[0] == "$" or any(isinstance(s, str) and s != s.strip() for s in segments):
        raise _fail(where, f"the path {text!r} names no attribute (blanks around a name, or `$` without a name)")
    return absolute, segments


def _choice(cond: dict[str, Any], option: str, choices: tuple[str, ...], where: str) -> str:
    value = cond.get(option, choices[0])
    if not isinstance(value, str) or value not in choices:
        raise _fail(where, f"{option} must be {', '.join(choices[:-1])} or {choices[-1]}")
    return value


def _nearest(base: Any, segments: tuple[Segment, ...]) -> str:
    """Path of the deepest existing parent of a missing attribute (for the finding's line)."""
    for length in range(len(segments) - 1, 0, -1):
        found = resolve_path(base, segments[:length])
        if found:
            parent = found[0]
            # a Terraform nested block is a list of blocks: point at the block itself
            return f"{parent.path}[0]" if isinstance(parent.value, list) and parent.value else parent.path
    return ""


def _is_set(value: Any, scope: Scope) -> Tri:
    """Whether an attribute with this value is set.

    For a Terraform provider an empty text and an empty list are the same as no argument at all, and
    a plan shows no difference either. In a Kubernetes object they are values.
    """
    if value is None or (_is_empty(value) and scope.resource is not None and scope.resource.source == "terraform"):
        return Tri.FALSE
    if isinstance(value, Unknown) and value.options:
        return _agreed(_is_set(option, scope) for option in value.options)
    return Tri.UNKNOWN if _may_be_missing(value) else Tri.TRUE


def _may_be_missing(value: Any) -> bool:
    """Whether all blocks of this name come from `dynamic` blocks that may have none."""
    if isinstance(value, list):
        return bool(value) and all(isinstance(block, MaybeBlock) for block in value)
    return isinstance(value, MaybeBlock)


def _is_empty(value: Any) -> bool:
    return isinstance(value, str | list) and not value


def _compile_presence(segments: tuple[Segment, ...], absolute: bool, wanted: str, want_present: bool) -> Evaluator:
    def presence(scope: Scope) -> Outcome:
        base = _base(scope, absolute)
        found = [(_is_set(r.value, scope) if r.complete else Tri.UNKNOWN, r) for r in resolve_path(base, segments)]
        present = max((state for state, _ in found), default=Tri.FALSE)
        result = present if want_present else _negate(present)
        if result is Tri.FALSE:
            return _FALSE
        if present is Tri.FALSE:  # and that is what the condition asks for
            path = found[0][1].path if found else _nearest(base, segments)
            return Outcome(result, (Hit(path, MISSING, absolute, wanted),))
        doubt = Unknown("a dynamic block iterates over an unknown collection")
        return Outcome(
            result,
            tuple(
                Hit(r.path, doubt if _may_be_missing(r.value) else r.value, absolute)
                for state, r in found
                if state is present
            ),
        )

    return presence


def _base(scope: Scope, absolute: bool) -> Any:
    return scope.resource.attributes if absolute and scope.resource is not None else scope.value


def _test_of(operator: str, operand: Any, ignore_case: bool, where: str) -> Test:
    """The test an operator stands for. A wrong operand is an error: it could never match anything."""
    if operator in {"equals", "not_equals", "contains"}:
        if not isinstance(operand, _ONE_VALUE):
            hint = " (`in` takes several)" if operator == "equals" else " (`not_in` takes several)"
            raise _fail(where, f"{operator} takes one value{hint if operator != 'contains' else ''}, got {operand!r}")
        if operator == "contains":
            return _test_contains(operand, ignore_case)
        test = _test_equals([operand], ignore_case)
    elif operator in {"in", "not_in"}:
        if not isinstance(operand, list) or not operand or not all(isinstance(o, _ONE_VALUE) for o in operand):
            raise _fail(where, f"{operator} takes a non-empty list of values, got {operand!r}")
        test = _test_equals(operand, ignore_case)
    elif operator in {"regex", "not_regex"}:
        if not isinstance(operand, str) or not operand:
            raise _fail(where, f"{operator} takes a regular expression")
        try:
            pattern = re.compile(operand, re.IGNORECASE if ignore_case else 0)
        except re.error as exc:
            raise _fail(where, f"invalid regular expression: {exc}") from exc
        test = _test_regex(pattern)
    elif operator in {"cidr_contains_any", "cidr_covers_any"}:
        blocks = operand if isinstance(operand, list) else [None]
        targets = [network for network in map(parse_network, blocks) if network is not None]
        if not targets or len(targets) != len(blocks):
            raise _fail(where, f"{operator} takes a list of CIDR blocks, got {operand!r}")
        return _test_cidr(targets) if operator == "cidr_contains_any" else _test_cidr_union(targets)
    else:
        if isinstance(operand, bool) or not isinstance(operand, int | float):
            raise _fail(where, f"{operator} takes a number")
        return _test_compare(operator, float(operand))
    return _negated(test) if operator in _NEGATED_OPERATORS else test


def _compile_leaf(cond: dict[str, Any], where: str) -> Evaluator:
    unknown_keys = sorted(set(cond) - set(_LEAF_OPERATORS) - set(_OPTIONS) - {"path"})
    if unknown_keys:
        raise _fail(where, f"unknown operator or option {unknown_keys[0]!r}")
    operators = [name for name in _LEAF_OPERATORS if name in cond]
    if len(operators) != 1:
        raise _fail(where, f"a condition needs exactly one operator, found {operators or 'none'}")
    operator, operand = operators[0], cond[operators[0]]
    absolute, segments = _path(cond.get("path"), where)
    wanted = str(cond["path"])
    for option, meant_for in _OPTIONS.items():
        if option in cond and operator not in meant_for:
            raise _fail(where, f"{option} has no effect with {operator}")
    if not isinstance(cond.get("ignore_case", False), bool):
        raise _fail(where, "ignore_case must be true or false")
    absent = _ABSENT[_choice(cond, "if_missing", ("safe", "unsafe", "unknown"), where)]
    quantifier = _choice(cond, "quantifier", ("any", "all"), where)
    if _choice(cond, "if_computed", ("unknown", "safe"), where) == "safe" and operator in _NEGATED_OPERATORS:
        raise _fail(where, f"if_computed: safe cannot be combined with {operator}")

    if operator in {"exists", "missing"}:
        if not isinstance(operand, bool):
            raise _fail(where, f"{operator} takes true or false")
        return _compile_presence(segments, absolute, wanted, operand is (operator == "exists"))

    test = _for_each_option(_test_of(operator, operand, cond.get("ignore_case", False), where), absent)
    if cond.get("if_computed") == "safe":
        inner = test
        test = lambda value: inner(_without_computed(value))  # noqa: E731

    def leaf(scope: Scope) -> Outcome:
        base = _base(scope, absolute)
        found = resolve_path(base, segments)
        if not found:
            return Outcome(absent, (Hit(_nearest(base, segments), MISSING, absolute, wanted),)) if absent else _FALSE
        results: list[tuple[Tri, Hit]] = []
        for item in found:
            if not item.complete:
                results.append((Tri.UNKNOWN, Hit(item.path, item.value, absolute)))
            elif absent and _is_empty(item.value) and _is_set(item.value, scope) is Tri.FALSE:
                results.append((absent, Hit(item.path, MISSING, absolute, wanted)))
            else:
                tri, suffix, shown = test(item.value)
                if tri is Tri.TRUE and isinstance(shown, Unknown) and shown.parts is not None:
                    shown = with_gaps(shown.parts)  # it is certain in spite of the gaps
                results.append((tri, Hit(item.path + suffix, shown, absolute, wanted)))
        tris = [tri for tri, _ in results]
        overall = min(tris) if quantifier == "all" else max(tris)
        if overall is Tri.FALSE:
            return _FALSE
        return Outcome(overall, tuple(hit for tri, hit in results if tri is overall))

    return leaf


# ---- ports

_PROTOCOL_NUMBERS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "-1": "all"}
_WITHOUT_PORTS = frozenset({"icmp", "icmpv6"})
_PROTOCOLS = frozenset({"tcp", "udp", "sctp"})
_ANY_NUMBER = (float("-inf"), float("inf"))


def _protocol_name(value: Any) -> str:
    number = as_number(value)
    text = str(int(number)) if number is not None and number.is_integer() else str(value).strip().lower()
    return _PROTOCOL_NUMBERS.get(text, text)


def _bounds(value: Any) -> tuple[float, float] | None:
    """The lowest and the highest number a value can be; None when it is no number."""
    if isinstance(value, Unknown):
        options = [as_number(option) for option in value.options or (None,)]
        known = [number for number in options if number is not None]
        return (min(known), max(known)) if len(known) == len(options) else _ANY_NUMBER
    number = as_number(value)
    return None if number is None else (number, number)


def _ports_within(low: Any, high: Any, ports: list[int]) -> Tri:
    """Whether a range from `low` to `high` includes one of the ports."""
    if isinstance(low, Unknown) and isinstance(high, Unknown) and low.options and low.options == high.options:
        return _agreed(_ports_within(option, option, ports) for option in low.options)  # the same one of several
    start, end = _bounds(low), _bounds(high)
    if start is None or end is None:
        return Tri.FALSE
    if any(start[1] <= port <= end[0] for port in ports):
        return Tri.TRUE
    return Tri.UNKNOWN if any(start[0] <= port <= end[1] for port in ports) else Tri.FALSE


def _protocols(value: Any, where: str) -> frozenset[str]:
    """The protocols a rule is about; empty when it names none."""
    if value is None:
        return frozenset()
    given = value if isinstance(value, list) else [value]
    names = {_protocol_name(name) for name in given if isinstance(name, str | int) and not isinstance(name, bool)}
    wrong = {name for name in names if name not in _PROTOCOLS and not (name.isdigit() and int(name) < 256)}
    if wrong or not names or len(given) != len([name for name in given if name is not None]):
        raise _fail(where, f"protocols takes tcp, udp, sctp or protocol numbers, got {value!r}")
    return frozenset(names)


def _compile_ports(spec: Any, where: str) -> Evaluator:
    if not isinstance(spec, dict) or set(spec) - {"from", "to", "protocol", "ports", "protocols"}:
        raise _fail(where, "port_range_overlaps takes from, to, ports and optionally protocol, protocols")
    ports = spec.get("ports")
    if (
        not isinstance(ports, list)
        or not ports
        or not all(isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535 for port in ports)
    ):
        raise _fail(where, "port_range_overlaps needs a non-empty list of port numbers (0 to 65535)")
    paths = {name: _path(spec.get(name), where) for name in ("from", "to")}
    protocol_path = _path(spec["protocol"], where) if "protocol" in spec else None
    allowed = _protocols(spec.get("protocols"), where)
    if "protocols" in spec and not allowed:
        raise _fail(where, "protocols takes tcp, udp, sctp or protocol numbers, got nothing")

    def read(scope: Scope, path: tuple[bool, tuple[Segment, ...]]) -> Hit | None:
        absolute, segments = path
        found = resolve_path(_base(scope, absolute), segments)
        return Hit(found[0].path, found[0].value, absolute) if found else None

    def by_protocol(protocol: Any, within: Tri, may_be_all: bool) -> Tri:
        if isinstance(protocol, Unknown):
            if protocol.options:
                return _agreed(by_protocol(option, within, may_be_all) for option in protocol.options)
            return Tri.UNKNOWN if may_be_all or within else Tri.FALSE
        name = _protocol_name(protocol)
        if name == "all":
            return Tri.TRUE
        return Tri.FALSE if name in _WITHOUT_PORTS or (allowed and name not in allowed) else within

    def run(scope: Scope) -> Outcome:
        if isinstance(scope.value, Unknown):
            return Outcome(Tri.UNKNOWN, (Hit("", scope.value),))
        low, high = read(scope, paths["from"]), read(scope, paths["to"])
        within = _ports_within(low.value, high.value, ports) if low and high else Tri.FALSE
        result, protocol = within, read(scope, protocol_path) if protocol_path is not None else None
        if protocol is not None:
            # With all protocols the ports are left out or 0: a known port rules that out.
            first = _bounds(low.value) if low else None
            result = by_protocol(protocol.value, within, may_be_all=first is None or first[0] <= 0)
        if result is Tri.FALSE:
            return _FALSE
        if result is Tri.UNKNOWN:
            sides = (protocol, low, high)
            return Outcome(result, tuple(side for side in sides if side and isinstance(side.value, Unknown))[:1])
        if protocol is not None and within is not Tri.TRUE:
            return Outcome(result, (protocol,))
        assert low is not None and high is not None
        shown = "-".join(as_text(side.value) or f"{(_bounds(side.value) or (0,))[0]:g}" for side in (low, high))
        return Outcome(result, (Hit(low.path, shown, low.absolute),))

    return run


# ---- relations


def _type_list(value: Any, where: str) -> list[str]:
    types = [value] if isinstance(value, str) else value
    if not isinstance(types, list) or not types or not all(isinstance(t, str) and t for t in types):
        raise _fail(where, "type must be a resource type or a list of resource types")
    return types


_ANY_INDEX = re.compile(r"\[(?:\d+|\*)\]")


def _via(value: Any, where: str) -> list[str]:
    """The attributes a relation goes through. An index says nothing here: `a[0].id` is `a.id`."""
    names = [value] if isinstance(value, str) else value
    if not isinstance(names, list) or not names or not all(isinstance(name, str) and name for name in names):
        raise _fail(where, "via must be an attribute or a list of attributes")
    for name in names:
        _path(name, where)
    return [_ANY_INDEX.sub("", name) for name in names]


def _best(candidates: Iterable[Resource], inner: Evaluator | None, ctx: Any) -> tuple[Tri, Resource | None]:
    """The candidate that comes closest to meeting the condition, and how close that is."""
    best, chosen = Tri.FALSE, None
    for candidate in candidates:
        result = Tri.TRUE if inner is None else inner(Scope(candidate.attributes, candidate, ctx)).tri
        if result > best:
            best, chosen = result, candidate
    return best, chosen


def _not_known(resource: Resource) -> tuple[Hit, ...]:
    return (Hit("", Note(f"{resource.address} has a value that is not known statically")),)


def _compile_related(spec: Any, where: str) -> Evaluator:
    """Resources that point at this one."""
    if not isinstance(spec, dict) or set(spec) - {"type", "via", "where"}:
        raise _fail(where, "related takes type, via and optionally where")
    types = _type_list(spec.get("type"), where)
    via = _via(spec["via"], where) if "via" in spec else None
    inner = _compile(spec["where"], f"{where}.where") if "where" in spec else None

    def run(scope: Scope) -> Outcome:
        if scope.resource is None or scope.ctx is None:
            return _FALSE
        graph = scope.ctx.graph
        best, found = _best(graph.referrers(scope.resource.id, types=types, via=via), inner, scope.ctx)
        if best is Tri.TRUE and found is not None:
            return Outcome(best, (Hit("", Note(f"{found.address} refers to this resource")),))
        if best is Tri.UNKNOWN and found is not None:
            return Outcome(best, _not_known(found))
        if via is not None:
            # One whose target the files do not tell may be meant for this resource.
            best, found = _best(graph.undecided_referrers(scope.resource, types, via), inner, scope.ctx)
            if best and found is not None:
                told = f"the files do not tell which resource {found.address} belongs to"
                return Outcome(Tri.UNKNOWN, (Hit("", Note(told)),))
        return _FALSE

    return run


def _compile_references(spec: Any, where: str) -> Evaluator:
    """Resources that this one points at."""
    if not isinstance(spec, dict) or set(spec) - {"type", "via", "where", "if_outside"}:
        raise _fail(where, "references takes type, via and optionally where, if_outside")
    types = _type_list(spec.get("type"), where)
    via = _via(spec["via"], where) if "via" in spec else None
    inner = _compile(spec["where"], f"{where}.where") if "where" in spec else None
    outside = _ABSENT[_choice(spec, "if_outside", ("safe", "unsafe", "unknown"), where)]
    if "if_outside" in spec and via is None:
        raise _fail(where, "if_outside needs via: the attribute that may name something outside the files")

    def run(scope: Scope) -> Outcome:
        if scope.resource is None or scope.ctx is None:
            return _FALSE
        graph = scope.ctx.graph
        candidates = graph.references(scope.resource.id, types=types, via=via)
        if not candidates and outside and via is not None:
            named = graph.names_something_outside(scope.resource, via)
            return Outcome(outside, (Hit(named[0], named[1], absolute=True),)) if named else _FALSE
        best, found = _best(candidates, inner, scope.ctx)
        if best is Tri.FALSE or found is None:
            return _FALSE
        if best is Tri.UNKNOWN:
            return Outcome(best, _not_known(found))
        if not via:
            return Outcome(best, (Hit("", Note(f"this resource refers to {found.address}")),))
        own_path = next((path for path, target in scope.resource.refs if target == found.id), via[0])
        return Outcome(best, (Hit(own_path, Note(f"refers to {found.address}"), absolute=True),))

    return run


def _compile_any_resource(spec: Any, where: str) -> Evaluator:
    if not isinstance(spec, dict) or set(spec) - {"type", "where", "same"}:
        raise _fail(where, "any_resource takes type and optionally where, same")
    types = _type_list(spec.get("type"), where)
    inner = _compile(spec["where"], f"{where}.where") if "where" in spec else None
    same = _via(spec["same"], where) if "same" in spec else []

    def agrees(one: Resource, other: Resource) -> Tri:
        """Whether two resources have the same provider configuration, region, ...

        One that is written for only one of them is the default of the provider for the other.
        """
        answers = [Tri.TRUE]
        for name in same:
            if name == "provider":
                answers.append(_tri(one.provider == other.provider))
                continue
            mine, theirs = one.attributes.get(name), other.attributes.get(name)
            decided = not isinstance(mine, Unknown) and not isinstance(theirs, Unknown) and bool(mine) == bool(theirs)
            answers.append(_tri((mine or None) == (theirs or None)) if decided else Tri.UNKNOWN)
        return min(answers)

    def run(scope: Scope) -> Outcome:
        resource = scope.resource
        if resource is None or scope.ctx is None:
            return _FALSE
        others = [
            (agrees(resource, other), other)
            for type_name in types
            for other in scope.ctx.graph.of_type(type_name, root=resource.root)
            if other.id != resource.id
        ]
        best, found = _best((other for agreement, other in others if agreement is Tri.TRUE), inner, scope.ctx)
        if best is Tri.TRUE and found is not None:
            return Outcome(best, (Hit("", Note(f"{found.address} is in the configuration")),))
        maybe, other = _best((other for agreement, other in others if agreement is Tri.UNKNOWN), inner, scope.ctx)
        found = found or (other if maybe else None)
        return Outcome(Tri.UNKNOWN, _not_known(found)) if found is not None else _FALSE

    return run


def _join_hit(prefix: str, relative: str) -> str:
    if not relative:
        return prefix
    if not prefix:
        return relative
    return f"{prefix}{relative}" if relative.startswith("[") else f"{prefix}.{relative}"


def _compile_any_item(spec: Any, where: str) -> Evaluator:
    """TRUE when at least one element found at `path` satisfies `where` on its own."""
    if not isinstance(spec, dict) or set(spec) != {"path", "where"}:
        raise _fail(where, "any_item takes exactly path and where")
    absolute, segments = _path(spec["path"], where)
    inner = _compile(spec["where"], f"{where}.where")

    def elements(scope: Scope) -> Iterable[Resolved]:
        for found in resolve_path(_base(scope, absolute), segments):
            if found.complete and isinstance(found.value, list):
                yield from resolve_path(found.value, (WILDCARD,), found.path)
            else:
                yield found

    def run(scope: Scope) -> Outcome:
        hits: dict[Tri, list[Hit]] = {Tri.TRUE: [], Tri.UNKNOWN: []}
        for element in elements(scope):
            if not element.complete:
                hits[Tri.UNKNOWN].append(Hit(element.path, element.value, absolute))
                continue
            outcome = inner(Scope(element.value, scope.resource, scope.ctx))
            if outcome.tri is Tri.FALSE:
                continue
            shown = outcome.hits[0] if outcome.hits else Hit("", element.value)
            if not shown.absolute:
                shown = Hit(_join_hit(element.path, shown.path), shown.value, absolute, shown.wanted)
            hits[outcome.tri].append(shown)
        best = Tri.TRUE if hits[Tri.TRUE] else Tri.UNKNOWN
        return Outcome(best, tuple(hits[best])) if hits[best] else _FALSE

    return run


# ---- a condition in words


def _plain(value: Any) -> str:
    return as_text(value) if as_text(value) is not None else json.dumps(value, default=str)  # type: ignore[return-value]


def _readable(path: str) -> str:
    """An attribute path as shown to users: without selector internals."""
    return path.replace("effective.", "").replace("[*]", "").removeprefix("$.")


def _listed(values: Any) -> str:
    return ", ".join(_plain(value) for value in (values if isinstance(values, list) else [values]))


_IN_WORDS: dict[str, tuple[str, str]] = {  # operator -> what holds, what does not
    "equals": ("is set to {}", "is not set to {}"),
    "in": ("is one of {}", "is not one of {}"),
    "exists": ("is set", "is not set"),
    "contains": ("includes {}", "does not include {}"),
    "regex": ("has the form that is looked for", "does not have the expected form"),
    "gt": ("is greater than {}", "is not greater than {}"),
    "gte": ("is at least {}", "is not at least {}"),
    "lt": ("is less than {}", "is not less than {}"),
    "lte": ("is at most {}", "is not at most {}"),
    "cidr_contains_any": ("contains {}", "does not contain {}"),
    "cidr_covers_any": ("covers {}", "does not cover {}"),
}
_OPPOSITES = {"not_equals": "equals", "not_in": "in", "not_regex": "regex", "missing": "exists"}


def _in_words(cond: dict[str, Any], holds: bool) -> str:
    """What it means that a condition holds, or that it does not: the evidence where no value shows it."""
    if "not" in cond:
        return _in_words(cond["not"], not holds)
    for keyword in ("all", "any"):
        if keyword in cond:
            together = (keyword == "all") is holds
            return ("; " if together else " or ").join(_in_words(part, holds) for part in cond[keyword])
    for keyword, (yes, no) in {
        "related": ("a {} refers to this resource", "no {} refers to this resource"),
        "references": ("this resource refers to a {}", "this resource refers to no {}"),
        "any_resource": ("there is a {} in the configuration", "there is no {} in the configuration"),
    }.items():
        if keyword in cond:
            types = cond[keyword]["type"]
            return (yes if holds else no).format(" or ".join(types) if isinstance(types, list) else types)
    if "any_item" in cond:
        return f"{'an' if holds else 'no'} element of {_readable(cond['any_item']['path'])} meets the condition"
    if "port_range_overlaps" in cond:
        ports = _listed(cond["port_range_overlaps"]["ports"])
        return f"the port range {'includes' if holds else 'does not include'} {ports}"
    operator = next(name for name in _LEAF_OPERATORS if name in cond)
    operand = cond[operator]
    if operator in _OPPOSITES:
        operator, holds = _OPPOSITES[operator], not holds
    if operator == "exists" and operand is False:
        holds = not holds
    return f"{_readable(cond['path'])} {_IN_WORDS[operator][not holds].format(_listed(operand))}"


# ---- putting conditions together


def _compile(cond: Any, where: str) -> Evaluator:
    if not isinstance(cond, dict) or not cond:
        raise _fail(where, "a condition must be a non-empty mapping")
    for keyword in ("all", "any"):
        if keyword in cond:
            if len(cond) != 1:
                raise _fail(where, f"'{keyword}' cannot be combined with other keys")
            parts = cond[keyword]
            if not isinstance(parts, list) or not parts:
                raise _fail(where, f"'{keyword}' needs a non-empty list of conditions")
            compiled = [_compile(part, f"{where}.{keyword}[{index}]") for index, part in enumerate(parts)]
            return _all(compiled) if keyword == "all" else _any(compiled)
    if "not" in cond:
        if len(cond) != 1:
            raise _fail(where, "'not' cannot be combined with other keys")
        inner = _compile(cond["not"], f"{where}.not")
        note = (Hit("", Note(_in_words(cond["not"], False))),)

        def negated(scope: Scope) -> Outcome:
            outcome = inner(scope)
            result = _negate(outcome.tri)
            if result is Tri.UNKNOWN:
                return Outcome(result, outcome.hits, outcome.weak)
            return Outcome(result, note) if result is Tri.TRUE else _FALSE

        return negated
    for keyword, compiler in (
        ("port_range_overlaps", _compile_ports),
        ("related", _compile_related),
        ("references", _compile_references),
        ("any_resource", _compile_any_resource),
        ("any_item", _compile_any_item),
    ):
        if keyword in cond:
            if len(cond) != 1:
                raise _fail(where, f"'{keyword}' cannot be combined with other keys")
            return compiler(cond[keyword], f"{where}.{keyword}")
    return _compile_leaf(cond, where)


def _first_hits(outcomes: list[Outcome]) -> tuple[Hit, ...]:
    return next((outcome.hits for outcome in outcomes if outcome.hits), ())


def _all(parts: list[Evaluator]) -> Evaluator:
    def run(scope: Scope) -> Outcome:
        outcomes: list[Outcome] = []
        for part in parts:
            outcome = part(scope)
            if outcome.tri is Tri.FALSE:
                return _FALSE
            outcomes.append(outcome)
        unknown = [outcome for outcome in outcomes if outcome.tri is Tri.UNKNOWN]
        if not unknown:
            return Outcome(Tri.TRUE, _first_hits(outcomes))
        # Weak when no part is known to hold. A single part is as weak as it is.
        weak = len(unknown) == len(outcomes) and (len(outcomes) > 1 or unknown[0].weak)
        return Outcome(Tri.UNKNOWN, _first_hits(unknown), weak)

    return run


def _any(parts: list[Evaluator]) -> Evaluator:
    def run(scope: Scope) -> Outcome:
        outcomes = [part(scope) for part in parts]
        true = [outcome for outcome in outcomes if outcome.tri is Tri.TRUE]
        if true:
            return Outcome(Tri.TRUE, tuple(hit for outcome in true for hit in outcome.hits))
        unknown = [outcome for outcome in outcomes if outcome.tri is Tri.UNKNOWN]
        if not unknown:
            return _FALSE
        return Outcome(Tri.UNKNOWN, _first_hits(unknown), all(outcome.weak for outcome in unknown))

    return run


def check_condition(condition: dict[str, Any], value: Any) -> Tri:
    """Evaluate one condition against a plain value (no resource, no graph)."""
    return _compile(condition, "condition")(Scope(value)).tri


# --------------------------------------------------------------------------- iteration and reporting

_FOR_EACH = re.compile(r"@(?P<name>[a-z_]+)(?:\((?P<args>[^)]*)\))?(?:\.(?P<path>.+))?\Z")
_PLACEHOLDER = re.compile(r"\{([a-z_]+(?:\.[^{}]+)?)\}")
_PLACEHOLDERS = frozenset({"resource", "label", "key", "value", "path"})
_PREFIX_CUT = re.compile(r"(\.[^.\[\]]+|\[[^\]]*\])\Z")


def _resource_path(item: Item, relative: str) -> str:
    """Translate an item-relative path into a resource attribute path."""
    current = relative
    while current:
        mapped = item.path_map.get(current)
        if mapped is not None:
            return mapped + relative[len(current) :]
        shorter = _PREFIX_CUT.sub("", current)
        if shorter == current:
            break
        current = shorter
    if not relative:
        return item.path
    if not item.path:
        return relative
    return f"{item.path}{relative}" if relative.startswith("[") else f"{item.path}.{relative}"


def _selector_arguments(name: str, text: str | None, source: str, where: str) -> tuple[str, ...]:
    """The arguments of a selector, checked: a wrong one would select nothing, and nobody would know."""
    made_for, known = SELECTOR_USE[name]
    if made_for != source:
        raise _fail(where, f"@{name} is a selector for {made_for} rules")
    arguments = tuple(argument.strip() for argument in (text or "").split(",") if argument.strip())
    if known is None:
        for argument in arguments:
            _path(argument, where)
        return arguments
    wrong = [argument for argument in arguments if argument not in known]
    if wrong:
        takes = f"takes {', '.join(known)}, not {wrong[0]}" if known else "takes no arguments"
        raise _fail(where, f"@{name} {takes}")
    return arguments


def _compile_iterator(spec: str | None, source: str, where: str) -> Callable[[Resource, Any], Iterable[Item]]:
    if spec is None:
        return lambda resource, ctx: (Item(value=resource.attributes),)
    if not spec.startswith("@"):
        _, segments = _path(spec, where)

        def by_path(resource: Resource, ctx: Any) -> Iterable[Item]:
            return [Item(value=r.value, path=r.path, key="") for r in resolve_path(resource.attributes, segments)]

        return by_path
    match = _FOR_EACH.match(spec)
    if match is None or match.group("name") not in SELECTORS:
        raise _fail(where, f"unknown selector in for_each: {spec!r} (known: {', '.join(sorted(SELECTORS))})")
    selector = SELECTORS[match.group("name")]
    args = _selector_arguments(match.group("name"), match.group("args"), source, where)
    sub = _path(match.group("path"), where)[1] if match.group("path") else None

    def by_selector(resource: Resource, ctx: Any) -> Iterable[Item]:
        items = selector(resource, ctx, args)
        if sub is None:
            return items
        expanded: list[Item] = []
        for item in items:
            for found in resolve_path(item.value, sub):
                expanded.append(
                    Item(value=found.value, path=_resource_path(item, found.path), key=item.key, label=item.label)
                )
        return expanded

    return by_selector


MAX_UNCUT = 10_000  # characters behind the limit that are still looked at: no secret is longer


def _cut(text: str, limit: int, ctx: Any) -> str:
    """The text in one line, masked while it is still whole and then cut."""
    return clean_line(ctx.redact(text[: limit + MAX_UNCUT]) if ctx is not None else text, limit)


def render_value(value: Any, limit: int = 120, ctx: Any = None) -> str:
    """Short, single-line, sanitised text for a value shown as evidence, without the secrets in it."""
    if value is MISSING:
        return "not set"
    if isinstance(value, Note):
        return _cut(value.text, limit, ctx)
    if isinstance(value, Unknown):
        return f"(not known statically: {clean_line(value.reason, 100)})"
    try:
        text = json.dumps(
            value, default=lambda o: "<unknown>" if isinstance(o, Unknown) else str(o), ensure_ascii=False
        )
    except (TypeError, ValueError):
        text = str(value)
    return _cut(text, limit, ctx)


def _render_message(template: str, resource: Resource, item: Item, hit: Hit | None, ctx: Any) -> str:
    def short(value: Any) -> str:
        text = as_text(value)
        return _cut(text, 80, ctx) if text else render_value(value, 80, ctx)

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name == "resource":
            return resource.address
        if name == "label":
            return item.label or "resource"
        if name == "key":
            return item.key
        if name == "value":
            if hit is None:
                return ""
            return short(hit.value)
        if name == "path":
            return _resource_path(item, hit.path) if hit else item.path
        found = resolve_path(item.value, name.removeprefix("item."))
        return short(found[0].value) if found else ""

    return _PLACEHOLDER.sub(replace, template)


def _resource_types(document: dict[str, Any], where: str) -> tuple[str, ...]:
    """The resource types of a rule. A name can only be checked for its form: Terraform or Kubernetes."""
    source = document["source"]
    types: list[str] = []
    for name in document["resource_types"]:
        if name.startswith("@"):
            if name not in TYPE_ALIASES:
                raise _fail(where, f"unknown resource type alias {name!r}")
            members = TYPE_ALIASES[name]
        else:
            members = (name,)
        if members[0][0].isupper() is not (source == "kubernetes"):
            form = "kinds such as Deployment" if source == "kubernetes" else "types such as aws_s3_bucket"
            raise _fail(where, f"resource_types: {name} cannot be in a {source} rule, which has {form}")
        types.extend(members)
    return tuple(dict.fromkeys(types))


def _message_template(document: dict[str, Any], where: str) -> str:
    template: str = document.get("message") or f"{document['title']}: {{resource}}"
    for name in _PLACEHOLDER.findall(template) if "message" in document else ():
        if name not in _PLACEHOLDERS and not name.startswith("item."):
            known = ", ".join(sorted(_PLACEHOLDERS))
            raise _fail(where, f"message: unknown placeholder {{{name}}} (known: {known}, item.<path>)")
    return template


def compile_rule(document: Any, origin: str) -> Rule:
    """Validate one rule document and turn it into a `Rule` with a `check` function."""
    if not isinstance(document, dict):
        raise RuleLoadError(f"{origin}: a rule must be a mapping")
    if isinstance(document.get("severity"), str):
        # `critical` and `CRITICAL` are the same, as in the config file.
        document = {**document, "severity": document["severity"].strip().upper()}
    errors = sorted(_VALIDATOR.iter_errors(document), key=lambda e: [str(p) for p in e.absolute_path])
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "rule"
        raise RuleLoadError(f"{origin}: {location}: {first.message}")
    rule_id = document["id"]
    where = f"{origin}: {rule_id}"
    try:
        types = _resource_types(document, where)
        iterate = _compile_iterator(document.get("for_each"), document["source"], f"{where}: for_each")
        fail_when = _compile(document["fail_when"], f"{where}: fail_when")
        unless = _compile(document["unless"], f"{where}: unless") if "unless" in document else None
        locate = _path(document["locate"], f"{where}: locate") if "locate" in document else None
        template = _message_template(document, where)
    except RuleLoadError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise RuleLoadError(f"{where}: {exc}") from exc
    each = document.get("each", False)

    def report(resource: Resource, item: Item, hit: Hit | None, failed: bool, ctx: Any) -> Match:
        if hit is None:
            path = item.path
        elif hit.absolute:
            path = hit.path
        else:
            path = _resource_path(item, hit.path)
        shown = hit.value if hit is not None else None
        if locate is not None:
            absolute, segments = locate
            located = resolve_path(_base(Scope(item.value, resource), absolute), segments)
            if located:
                path = located[0].path if absolute else _resource_path(item, located[0].path)
                shown = located[0].value
        if hit is None:
            evidence = ""
        elif isinstance(shown, Note):
            evidence = f"{path} {shown.text}" if hit.absolute and path else shown.text
        elif shown is MISSING:
            evidence = f"{_readable(hit.wanted) or 'attribute'} is not set"
        else:
            evidence = f"{path or 'value'} = {render_value(shown, ctx=ctx)}"
        # The reason why a value is not known is worded by ConfigSentry and is not part of what it is.
        plain = hit is not None and shown is not MISSING and not isinstance(shown, Note | Unknown)
        value = render_value(shown, 200, ctx) if plain else ""
        if failed:
            return Match(
                path=path,
                message=_render_message(template, resource, item, hit, ctx) + item.note,
                evidence=item.evidence or evidence,
                key="/".join(filter(None, (item.key, value))) if each else item.key or value,
            )
        subject = f"{resource.address}, {item.label}" if item.label else resource.address
        return Match(
            status="unknown",
            path=path,
            message=f"Needs review - {document['title']}: a value is not known statically ({subject})",
            evidence=evidence,
            key=item.key or value,
        )

    def check(resource: Resource, ctx: Any) -> Iterable[Match]:
        for item in iterate(resource, ctx):
            scope = Scope(item.value, resource, ctx)
            outcome = fail_when(scope)  # first: most items fail nothing, and then the exemption is not needed
            if outcome.tri is Tri.FALSE:
                continue
            exempt = unless(scope) if unless is not None else _FALSE
            if exempt.tri is Tri.TRUE:
                continue
            if outcome.tri is Tri.UNKNOWN and outcome.weak and not isinstance(item.value, Unknown):
                # Nothing about this item is known. When the item as a whole is the unknown (a
                # policy taken from a variable), that one fact is still worth a review.
                continue
            if outcome.tri is Tri.TRUE and exempt.tri is Tri.FALSE and item.certain:
                hits = tuple({hit.path: hit for hit in reversed(outcome.hits)}.values())[::-1]
                for hit in (hits if each else outcome.hits[:1]) or (None,):
                    yield report(resource, item, hit, True, ctx)
            else:
                # What is asked about is the value that is not known, also when it is the exemption.
                hits = outcome.hits if outcome.tri is Tri.UNKNOWN or exempt.tri is Tri.FALSE else exempt.hits
                yield report(resource, item, hits[0] if hits else None, False, ctx)

    return Rule(
        id=rule_id,
        title=document["title"],
        severity=Severity(document["severity"]),
        category=document["category"],
        source=document["source"],
        resource_types=types,
        description=document["description"].strip(),
        rationale=document["rationale"].strip(),
        remediation=document["remediation"].strip(),
        fix_snippet=document["fix_snippet"].rstrip(),
        references=tuple(document["references"]),
        check=check,
        origin=origin,
    )

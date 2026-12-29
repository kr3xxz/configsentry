"""Terraform's functions: a fixed table of pure Python helpers.

An argument is converted to the type of its parameter first, as Terraform does. Two kinds of failure
are kept apart, because `try()` and `can()` depend on it: what Terraform refuses too is a value with
the `error` mark, what is only not evaluated here is an unknown value without it.
"""

from __future__ import annotations

import base64
import itertools
import json
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from configsentry.models import Unknown, contains_unknown, is_unknown
from configsentry.parsers.tf_values import (
    MAX_ITEMS,
    MAX_TEXT,
    Items,
    Map,
    bounded,
    contains_error,
    distinct,
    equal,
    gap,
    is_open,
    join_template,
    kind_of,
    make_list,
    make_set,
    one_of,
    read_number,
    sure_of,
    to_bool,
    to_number,
    to_text,
    unify,
    unknown_position,
)

__all__ = ["FUNCTIONS", "call_function"]

MAX_RANGE = 5000
_MAX_WIDTH = 200
_MAX_FLATTEN = 32


class Unsupported(Exception):
    """Valid in Terraform, but not evaluated here."""


@dataclass(frozen=True)
class Function:
    """A function and its parameters, one letter each.

    `s` text, `n` number, `l` list, set or tuple, `m` map or object, `a` anything, null included. A
    small letter asks for a completely known argument; the helper behind a capital letter deals with
    unknown arguments and unknown parts itself.
    """

    call: Callable[..., Any]
    params: str
    rest: str = ""  # type of any further arguments


# --------------------------------------------------------------------------- texts


_VERB = re.compile(r"%(?P<flags>[-+ 0]*)(?P<width>\d+)?(?:\.(?P<digits>\d+))?(?P<verb>[a-zA-Z%])")


def _formatted(match: re.Match[str], value: Any) -> Any:
    """One verb of format(). The forms with a width or a precision mean the same in Python."""
    if is_unknown(value):
        return value
    verb, flags, width = match["verb"], match["flags"], int(match["width"] or 0)
    if max(width, int(match["digits"] or 0)) > _MAX_WIDTH:
        raise Unsupported
    if verb in "sqv":
        text = to_text(value)
        if text is None and verb == "v":
            text = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        if text is None:
            raise TypeError("unsupported format argument")
        if verb == "q":
            text = json.dumps(text, ensure_ascii=False)
        if match["digits"] or set(flags) - {"-"}:
            raise Unsupported
        return text.ljust(width) if "-" in flags else text.rjust(width)
    if verb == "t":
        truth = to_bool(value)
        if truth is None:
            raise TypeError("unsupported format argument")
        return "true" if truth else "false"
    number = to_number(value)
    if number is None:
        raise TypeError("unsupported format argument")
    if verb in "dxXo" and number == int(number):
        return match.group() % int(number)
    if verb in "feEgG":
        return match.group() % number
    raise Unsupported


def _format(spec: str, *args: Any) -> Any:
    pieces: list[Any] = []
    position = used = 0
    while (start := spec.find("%", position)) >= 0:
        pieces.append(spec[position:start])
        match = _VERB.match(spec, start)
        if match is None:
            raise Unsupported
        position = match.end()
        if match["verb"] == "%":
            pieces.append("%")
            continue
        if used >= len(args):
            raise ValueError("not enough arguments")
        pieces.append(_formatted(match, args[used]))
        used += 1
    if used < len(args):
        raise ValueError("too many arguments")
    pieces.append(spec[position:])
    return join_template([piece for piece in pieces if not (isinstance(piece, str) and piece == "")] or [""])


def _join(separator: str, *lists: Any) -> Any:
    pieces: list[Any] = []
    first = True
    for value in lists:
        if is_unknown(value) or is_open(value):
            unknown = value if is_unknown(value) else next((item for item in value if is_unknown(item)), None)
            known = [item for part in lists if isinstance(part, list) for item in part if isinstance(item, str)]
            ref = unknown.ref if unknown is not None else None
            return Unknown("join() over a list that is not completely known", ref=ref, seen=tuple(known))
        if not isinstance(value, list):
            raise TypeError("join() needs lists")
        for element in value:
            text = element if is_unknown(element) else to_text(element)
            if text is None:
                raise TypeError("join() needs texts")
            pieces += [text] if first else [separator, text]
            first = False
    return join_template([piece for piece in pieces if not (isinstance(piece, str) and piece == "")] or [""])


def _replace(value: str, old: str, new: str) -> str:
    if len(old) > 1 and old.startswith("/") and old.endswith("/"):
        raise Unsupported  # a regular expression from the scanned files is never run
    if len(new) * value.count(old) > MAX_TEXT:
        raise Unsupported
    return value.replace(old, new)


def _split(separator: str, value: str) -> list[Any]:
    return Items(value.split(separator) if separator else list(value), "list")


def _substr(value: str, offset: Any, length: Any) -> str:
    start = int(offset) + (len(value) if offset < 0 else 0)
    if start < 0:
        raise ValueError("offset is before the start of the text")
    return value[start:] if length < 0 else value[start : start + int(length)]


def _title(value: str) -> str:
    return re.sub(r"(?<!\w)[^\W\d_]", lambda match: match.group().upper(), value)


def _base64decode(value: str) -> str:
    raw = base64.b64decode(value, validate=True)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("the decoded data is no text") from exc


def _jsondecode(value: str) -> Any:
    return json.loads(value, parse_int=read_number, parse_float=read_number)


def _jsonencode(value: Any) -> Any:
    if is_unknown(value):
        return Unknown(f"jsonencode() of an unknown value ({value.reason})", ref=value.ref, partial=value.partial)
    if contains_unknown(value):
        return Unknown("jsonencode() of a partly unknown value", partial=value)
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


# --------------------------------------------------------------------------- lists


def _whole(value: Any) -> int:
    if value != int(value):
        raise ValueError("a whole number is needed")
    return int(value)


def _element(value: list[Any], index: Any) -> Any:
    if not value:
        raise ValueError("element() of an empty list")
    place = _whole(index)
    sure = sure_of(value)
    if sure is not None:
        return value[place] if 0 <= place < sure else unknown_position(value)
    return value[place % len(value)]


def _slice(value: list[Any], start: Any, end: Any) -> list[Any]:
    first, last = _whole(start), _whole(end)
    sure = sure_of(value)
    if sure is not None and last > sure:
        raise Unsupported
    if not 0 <= first <= last <= len(value):
        raise ValueError("slice() outside the list")
    return make_list(value[first:last], kind_of(value))


def _reverse(value: list[Any]) -> list[Any]:
    kind = "list" if kind_of(value) == "set" else kind_of(value)
    return make_list(reversed(value), kind, 0 if is_open(value) else None)


def _concat(*lists: Any) -> list[Any]:
    out: list[Any] = []
    sure: int | None = None
    kinds: set[str] = set()
    for item in lists:
        if is_unknown(item):
            sure = len(out) if sure is None else sure
            out.append(gap(item))
            continue
        if not isinstance(item, list):
            raise TypeError("concat() needs lists")
        certain = sure_of(item)
        if certain is not None and sure is None:
            sure = len(out) + certain
        kinds.add(kind_of(item))
        out.extend(item)
        if len(out) > MAX_ITEMS:
            raise Unsupported
    return make_list(out, "list" if kinds == {"list"} else "tuple", sure)


def _flatten(value: list[Any]) -> list[Any]:
    out: list[Any] = []
    sure: list[int] = []

    def walk(items: list[Any], depth: int) -> None:
        certain = sure_of(items)
        for index, item in enumerate(items):
            if index == certain:
                sure.append(len(out))
            if isinstance(item, list) and depth < _MAX_FLATTEN:
                walk(item, depth + 1)
            elif is_unknown(item):  # it may be a list itself
                sure.append(len(out))
                out.append(gap(item))
            else:
                out.append(item)
            if len(out) > MAX_ITEMS:
                raise Unsupported
        if certain == len(items):
            sure.append(len(out))

    walk(value, 0)
    return make_list(out, "tuple", min(sure) if sure else None)


def _compact(value: list[Any]) -> list[Any]:
    out: list[Any] = []
    sure = sure_of(value)
    for item in value:
        if is_unknown(item):  # it may be empty, and then it is left out
            sure = len(out) if sure is None else min(sure, len(out))
            out.append(gap(item))
        elif item is not None and item != "":
            text = to_text(item)
            if text is None:
                raise TypeError("compact() needs texts")
            out.append(text)
    return Items(out, "list", None if sure is None else min(sure, len(out)))


def _distinct(value: list[Any]) -> list[Any]:
    out, sure = distinct(value)
    certain = sure_of(value)
    if certain is not None:
        sure = min(certain, len(out)) if sure is None else min(certain, sure)
    return Items(out, "list", sure)


def _sort(value: list[Any]) -> list[Any]:
    if contains_unknown(value) or is_open(value):
        return Items(value, "list", 0)
    texts = [to_text(item) for item in value]
    if None in texts:
        raise TypeError("sort() needs texts")
    return Items(sorted(text for text in texts if text is not None), "list")


def _one(value: Any) -> Any:
    if is_unknown(value):
        return value
    if not isinstance(value, list):
        raise TypeError("one() needs a list")
    if is_open(value):
        return value[0] if sure_of(value) else unknown_position(value)
    if len(value) > 1:
        raise ValueError("one() needs zero or one element")
    return value[0] if value else None


def _range(*args: Any) -> list[Any]:
    if len(args) > 3:
        raise ValueError("range() takes one to three numbers")
    start, end = (0, args[0]) if len(args) == 1 else (args[0], args[1])
    step = args[2] if len(args) == 3 else (1 if end >= start else -1)
    if step == 0:
        raise ValueError("range() with a step of 0")
    if any(value != int(value) for value in (start, end, step)):
        raise Unsupported
    span = range(int(start), int(end), int(step))  # nothing is allocated yet
    if (int(end) - int(start)) // int(step) > MAX_RANGE:
        raise Unsupported
    return Items(span, "list")


def _setproduct(*lists: Any) -> list[Any]:
    """Every combination of one element of each list; the last list changes fastest."""
    if len(lists) < 2 or not all(isinstance(value, list) for value in lists):
        raise TypeError("setproduct() needs two or more lists")
    if any(is_open(value) for value in lists):
        raise Unsupported
    if math.prod(len(value) for value in lists) > MAX_RANGE:
        raise Unsupported
    return Items((Items(chosen, "tuple") for chosen in itertools.product(*lists)), "list")


def _alltrue(value: list[Any]) -> Any:
    unknown = None
    for item in value:
        if is_unknown(item):
            unknown = item
        elif to_bool(item) is not True:
            return False
    return True if unknown is None else Unknown(f"alltrue() with an unknown element ({unknown.reason})")


def _anytrue(value: list[Any]) -> Any:
    unknown = None
    for item in value:
        if is_unknown(item):
            unknown = item
        elif to_bool(item) is True:
            return True
    return False if unknown is None else Unknown(f"anytrue() with an unknown element ({unknown.reason})")


def _contains(value: list[Any], wanted: Any) -> Any:
    unknown = False
    for item in value:
        same = equal(item, wanted)
        if same:
            return True
        unknown = unknown or same is None
    return Unknown("contains() with something unknown") if unknown or is_open(value) else False


def _length(value: Any) -> Any:
    if is_unknown(value) or is_open(value):
        return Unknown("length of something that is not completely known")
    if value is None or not isinstance(value, str | list | dict):
        raise TypeError("length() needs a text or a collection")
    return len(value)


def _sum(value: list[Any]) -> Any:
    numbers = [to_number(item) for item in value]
    if not numbers or None in numbers:
        raise ValueError("sum() needs numbers")
    return sum(number for number in numbers if number is not None)


def _either(possible: list[Any], reason: str) -> Any:
    """One of these values, most likely the first one: it is not known whether that one is empty."""
    first, value = possible[0], one_of(possible, reason)
    if isinstance(first, Unknown) and isinstance(value, Unknown) and value.ref is None and first.ref is not None:
        return Unknown(value.reason, ref=first.ref, options=value.options, seen=value.seen)
    return value


def _coalesce(*values: Any) -> Any:
    possible: list[Any] = []
    for value in values:
        if is_unknown(value) or (value is not None and value != ""):
            possible.append(value)
            if not is_unknown(value):
                break
    if not possible:
        raise ValueError("coalesce() has no non-empty argument")
    if not is_unknown(possible[0]):
        return possible[0]
    return _either(possible, f"coalesce() reached an unknown value: {possible[0].reason}")


def _coalescelist(*values: Any) -> Any:
    possible: list[Any] = []
    for value in values:
        if value is not None and not is_unknown(value) and not isinstance(value, list):
            raise TypeError("coalescelist() needs lists")
        if is_unknown(value) or value:
            possible.append(value)
            if not is_unknown(value) and sure_of(value) != 0:
                break
    if not possible:
        raise ValueError("coalescelist() has no non-empty argument")
    if not is_unknown(possible[0]) and sure_of(possible[0]) != 0:
        return possible[0]
    return _either(possible, "coalescelist() reached an unknown list")


# --------------------------------------------------------------------------- maps


def _merge(*maps: Any) -> Any:
    """Later arguments win. What stands behind the last unknown map is certain."""
    known: dict[str, Any] = {}
    unknown: Unknown | None = None
    kinds: set[str] = set()
    for item in maps:
        if item is None:
            continue
        if is_unknown(item):
            unknown = item
            known = dict(item.partial) if isinstance(item.partial, dict) else {}
        elif isinstance(item, dict):
            kinds.add(kind_of(item))
            known.update(item)
        else:
            raise TypeError("merge() needs maps")
    if unknown is not None:
        seen = tuple(item for item in maps if isinstance(item, dict))
        return Unknown(f"merge() with an unknown map ({unknown.reason})", ref=unknown.ref, partial=known, seen=seen)
    return Map(known) if kinds == {"map"} else known


def _lookup(mapping: Any, key: str, *default: Any) -> Any:
    if len(default) > 1:
        raise ValueError("lookup() takes two or three arguments")
    if is_unknown(mapping):
        if isinstance(mapping.partial, dict) and key in mapping.partial:
            return mapping.partial[key]
        reason = f"lookup() in an unknown map ({mapping.reason})"
        return _either([Unknown(reason, ref=mapping.ref), *default], reason)
    if key in mapping:
        return mapping[key]
    if default:
        return default[0]
    raise KeyError(key)


def _keys(mapping: Any) -> Any:
    if is_unknown(mapping):
        raise Unsupported
    return make_list(sorted(mapping), "list" if isinstance(mapping, Map) else "tuple")


def _values(mapping: Any) -> Any:
    if is_unknown(mapping):
        return Unknown(f"values() of an unknown map ({mapping.reason})", ref=mapping.ref)
    return make_list((mapping[key] for key in sorted(mapping)), "list" if isinstance(mapping, Map) else "tuple")


def _zipmap(keys: list[Any], values: list[Any]) -> dict[str, Any]:
    names = [None if is_unknown(key) else to_text(key) for key in keys]
    if is_open(keys) or is_open(values) or any(is_unknown(key) for key in keys):
        raise Unsupported
    if len(names) != len(values) or None in names:
        raise ValueError("zipmap() needs a value for each key")
    out = {str(name): value for name, value in zip(names, values, strict=True)}
    return Map(out) if kind_of(values) == "list" else out


# --------------------------------------------------------------------------- conversions


def _tolist(value: Any) -> Any:
    if value is None or is_unknown(value):
        return value
    if not isinstance(value, list):
        raise TypeError("not a list")
    return Items(unify(value), "list", sure_of(value))


def _toset(value: Any) -> Any:
    if value is None or is_unknown(value):
        return value
    if not isinstance(value, list):
        raise TypeError("not a set")
    return Items(distinct(value)[0], "set", 0) if is_open(value) else make_set(unify(value))


def _tomap(value: Any) -> Any:
    if value is None or is_unknown(value):
        return value
    if not isinstance(value, dict):
        raise TypeError("not a map")
    return Map(zip(value, unify(list(value.values())), strict=True))


def _simple(convert: Callable[[Any], Any]) -> Callable[[Any], Any]:
    def call(value: Any) -> Any:
        result = None if value is None else convert(value)
        if value is not None and result is None:
            raise ValueError("cannot be converted")
        return result

    return call


def _identity(value: Any) -> Any:
    return value


FUNCTIONS: dict[str, Function] = {
    "abs": Function(abs, "n"),
    "alltrue": Function(_alltrue, "L"),
    "anytrue": Function(_anytrue, "L"),
    "base64decode": Function(_base64decode, "s"),
    "base64encode": Function(lambda v: base64.b64encode(v.encode("utf-8")).decode("ascii"), "s"),
    "ceil": Function(math.ceil, "n"),
    "chomp": Function(lambda v: v.rstrip("\r\n"), "s"),
    "coalesce": Function(_coalesce, "", "A"),
    "coalescelist": Function(_coalescelist, "", "A"),
    "compact": Function(_compact, "L"),
    "concat": Function(_concat, "", "A"),
    "contains": Function(_contains, "LA"),
    "distinct": Function(_distinct, "L"),
    "element": Function(_element, "Ln"),
    "endswith": Function(lambda v, suffix: v.endswith(suffix), "ss"),
    "flatten": Function(_flatten, "L"),
    "floor": Function(math.floor, "n"),
    "format": Function(_format, "s", "A"),
    "join": Function(_join, "s", "A"),
    "jsondecode": Function(_jsondecode, "s"),
    "jsonencode": Function(_jsonencode, "A"),
    "keys": Function(_keys, "M"),
    "length": Function(_length, "A"),
    "lookup": Function(_lookup, "Ms", "A"),
    "lower": Function(lambda v: v.lower(), "s"),
    "max": Function(lambda *v: max(v), "n", "n"),
    "merge": Function(_merge, "", "A"),
    "min": Function(lambda *v: min(v), "n", "n"),
    "nonsensitive": Function(_identity, "A"),
    "one": Function(_one, "A"),
    "range": Function(_range, "n", "n"),
    "replace": Function(_replace, "sss"),
    "reverse": Function(_reverse, "L"),
    "sensitive": Function(_identity, "A"),
    "setproduct": Function(_setproduct, "", "A"),
    "slice": Function(_slice, "Lnn"),
    "sort": Function(_sort, "L"),
    "split": Function(_split, "ss"),
    "startswith": Function(lambda v, prefix: v.startswith(prefix), "ss"),
    "strcontains": Function(lambda v, part: part in v, "ss"),
    "substr": Function(_substr, "snn"),
    "sum": Function(_sum, "l"),
    "title": Function(_title, "s"),
    "tobool": Function(_simple(to_bool), "a"),
    "tolist": Function(_tolist, "A"),
    "tomap": Function(_tomap, "A"),
    "tonumber": Function(_simple(to_number), "a"),
    "toset": Function(_toset, "A"),
    "tostring": Function(_simple(to_text), "a"),
    "trim": Function(lambda v, chars: v.strip(chars) if chars else v, "ss"),
    "trimprefix": Function(lambda v, prefix: v.removeprefix(prefix), "ss"),
    "trimspace": Function(lambda v: v.strip(), "s"),
    "trimsuffix": Function(lambda v, suffix: v.removesuffix(suffix), "ss"),
    "upper": Function(lambda v: v.upper(), "s"),
    "values": Function(_values, "M"),
    "zipmap": Function(_zipmap, "LL"),
}

# What Terraform would refuse, too. Anything else that goes wrong is a limit of this evaluator.
_REFUSED = (TypeError, ValueError, KeyError, IndexError, ZeroDivisionError)
_NOT_EVALUATED = (Unsupported, RecursionError, OverflowError, MemoryError)
_CONVERT: dict[str, Callable[[Any], Any]] = {
    "s": to_text,
    "n": to_number,
    "l": lambda value: value if isinstance(value, list) else None,
    "m": lambda value: value if isinstance(value, dict) else None,
}


def call_function(name: str, args: list[Any]) -> Any:
    """The result of a function call; `Unknown` when it cannot be told."""
    failed = next((arg for arg in args if is_unknown(arg) and arg.error), None)
    if failed is not None:
        return Unknown(f"{name}() has an argument that cannot be evaluated ({failed.reason})", error=True)
    function = FUNCTIONS.get(name)
    if function is None:
        return Unknown(f"function {name}() is not evaluated statically", seen=tuple(args))
    more = len(args) - len(function.params)
    if more < 0 or (more and not function.rest):
        return Unknown(f"{name}() has the wrong number of arguments", error=True)
    ready: list[Any] = []
    for code, arg in zip(function.params + function.rest * more, args, strict=True):
        if is_unknown(arg):
            if code.islower():
                return Unknown(f"{name}() has an unknown argument ({arg.reason})", ref=arg.ref, seen=tuple(args))
        elif code.islower() and isinstance(arg, list | dict) and contains_unknown(arg):
            return Unknown(f"{name}() has a partly unknown argument", seen=tuple(args))
        elif code not in "aA":
            arg = _CONVERT[code.lower()](arg)
            if arg is None:
                return Unknown(f"{name}() has an argument of the wrong type", error=True)
        ready.append(arg)
    try:
        return bounded(function.call(*ready))
    except _NOT_EVALUATED:
        return Unknown(f"{name}() is not evaluated for these arguments", seen=tuple(args))
    except _REFUSED as exc:
        if any(contains_error(arg) for arg in args) or not any(contains_unknown(arg) for arg in args):
            return Unknown(f"{name}() could not be evaluated: {exc}", error=True)
        return Unknown(f"{name}() has a partly unknown argument", seen=tuple(args))

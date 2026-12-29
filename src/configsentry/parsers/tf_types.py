"""The declared type of a Terraform variable, and the conversion of a value to it."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from lark import Token, Tree

from configsentry.models import is_unknown
from configsentry.parsers.tf_eval import meaningful_trees, static_key, static_name, static_string, unwrap_term
from configsentry.parsers.tf_values import Items, Map, make_set, sure_of, to_bool, to_number, to_text, unify

__all__ = ["ANY", "Type", "convert", "read_type"]

_MAX_DEPTH = 40
_SIMPLE = {"string": to_text, "number": to_number, "bool": to_bool}


@dataclass(frozen=True)
class Type:
    """A type constraint. `of` is the element type of a list, set or map, `parts` those of a tuple."""

    kind: str = "any"
    of: Type | None = None
    parts: tuple[Type, ...] = ()
    fields: tuple[tuple[str, Type, bool, Any], ...] = ()  # of an object: name, type, optional, default


ANY = Type()


def _call(node: Tree[Token]) -> tuple[str, list[Tree[Token]]]:
    """Name and arguments of a function call node."""
    names = [c for c in node.children if isinstance(c, Tree) and c.data == "identifier"]
    arguments = next((c for c in node.children if isinstance(c, Tree) and c.data == "arguments"), None)
    return str(names[0].children[0]) if names else "", meaningful_trees(arguments) if arguments is not None else []


def read_type(node: Tree[Token], value_of: Callable[[Tree[Token]], Any], depth: int = 0) -> Type:
    """The type an expression such as `map(object({ a = optional(string, "x") }))` describes.

    `value_of` evaluates the default inside `optional()`. What is not understood is "any".
    """
    simple = static_name(node) or static_string(node)  # quoted: the spelling before Terraform 0.12
    if simple is not None:
        if simple in {"list", "set", "map"}:
            return Type(simple, of=ANY)
        return Type(simple if simple in _SIMPLE else "any")
    inner = unwrap_term(node)
    if inner.data != "function_call" or depth > _MAX_DEPTH:
        return ANY
    name, arguments = _call(inner)
    if len(arguments) != 1:
        return ANY
    if name in {"list", "set", "map"}:
        return Type(name, of=read_type(arguments[0], value_of, depth + 1))
    body = unwrap_term(arguments[0])
    if name == "tuple" and body.data == "tuple":
        return Type("tuple", parts=tuple(read_type(part, value_of, depth + 1) for part in meaningful_trees(body)))
    if name == "object" and body.data == "object":
        fields = []
        for element in body.children:
            key_node = element.children[0] if isinstance(element, Tree) and element.data == "object_elem" else None
            key = static_key(key_node) if isinstance(key_node, Tree) else None
            if key is None or not isinstance(element, Tree):
                continue
            wanted, optional, default = meaningful_trees(element)[-1], False, None
            call = unwrap_term(wanted)
            if call.data == "function_call" and _call(call)[0] == "optional" and _call(call)[1]:
                wanted, *rest = _call(call)[1]
                optional, default = True, value_of(rest[0]) if rest else None
            fields.append((key, read_type(wanted, value_of, depth + 1), optional, default))
        return Type("object", fields=tuple(fields))
    return ANY


def convert(value: Any, wanted: Type, depth: int = 0) -> Any:
    """The value as Terraform hands it to the module; unchanged where it does not fit the type."""
    if value is None or is_unknown(value) or wanted.kind == "any" or depth > _MAX_DEPTH:
        return value
    if wanted.kind in _SIMPLE:
        result = _SIMPLE[wanted.kind](value)
        return value if result is None else result
    if isinstance(value, dict):
        if wanted.kind == "object":
            return _to_object(value, wanted, depth)
        if wanted.kind == "map" and wanted.of is not None:
            items = [convert(item, wanted.of, depth + 1) for item in value.values()]
            return Map(zip(value, unify(items) if wanted.of.kind == "any" else items, strict=True))
        return value
    if not isinstance(value, list):
        return value
    if wanted.kind == "tuple" and len(wanted.parts) == len(value):
        return [convert(item, part, depth + 1) for item, part in zip(value, wanted.parts, strict=True)]
    if wanted.kind in {"list", "set"} and wanted.of is not None:
        items = [convert(item, wanted.of, depth + 1) for item in value]
        if wanted.of.kind == "any":
            items = unify(items)
        sure = sure_of(value)
        return make_set(items) if wanted.kind == "set" and sure is None else Items(items, wanted.kind, sure)
    return value


def _to_object(value: dict[str, Any], wanted: Type, depth: int) -> dict[str, Any]:
    """The declared attributes only; an optional one that is missing or null gets its default."""
    out: dict[str, Any] = {}
    for name, kind, optional, default in wanted.fields:
        given = value.get(name)
        if given is None and optional:
            given = default
        elif name not in value:
            continue
        out[name] = convert(given, kind, depth + 1)
    return out

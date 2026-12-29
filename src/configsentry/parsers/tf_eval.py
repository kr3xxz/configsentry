"""Evaluate python-hcl2 expression nodes with `Unknown` for everything not statically known.

The evaluator walks the raw Lark parse tree produced by `hcl2.parses_to_tree`. It never executes
anything: functions are a fixed table of pure Python helpers (`tf_functions`), and names are resolved
through a `Resolver` supplied by the Terraform parser.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from functools import lru_cache
from typing import Any, Protocol

import hcl2
from hcl2.utils import process_escape_sequences
from lark import Token, Tree

from configsentry.models import Unknown, is_unknown
from configsentry.parsers.hcl_text import restore, rewrite
from configsentry.parsers.tf_functions import call_function
from configsentry.parsers.tf_values import (
    MAX_ITEMS,
    bounded,
    contains_error,
    entries,
    equal,
    identity,
    is_open,
    join_template,
    kind_of,
    make_list,
    named,
    one_of,
    read_number,
    sure_of,
    to_bool,
    to_number,
    to_text,
    unknown_position,
    weigh,
)

__all__ = [
    "GRAMMAR_RULES_USED",
    "TOO_DEEP",
    "TOO_EXPENSIVE",
    "Accessor",
    "Budget",
    "Evaluator",
    "ExpressionTooDeep",
    "ExpressionTooExpensive",
    "Instance",
    "PerInstance",
    "Resolver",
    "apply_accessors",
    "evaluate_text",
    "heredoc_body",
    "meaningful_trees",
    "parse_expression",
    "spelled",
    "static_key",
    "static_name",
    "static_string",
    "unwrap_term",
]

# Grammar rule names this module and parsers/terraform.py rely on. A test checks that the
# installed python-hcl2 still defines every one of them.
GRAMMAR_RULES_USED: tuple[str, ...] = (
    "start",
    "body",
    "attribute",
    "block",
    "new_line_or_comment",
    "identifier",
    "keyword",
    "literal_value",
    "int_lit",
    "float_lit",
    "string",
    "string_part",
    "interpolation",
    "conditional",
    "binary_op",
    "binary_term",
    "binary_operator",
    "unary_op",
    "expr_term",
    "tuple",
    "object",
    "object_elem",
    "object_elem_key",
    "heredoc_template",
    "heredoc_template_trim",
    "function_call",
    "arguments",
    "index_expr_term",
    "get_attr_expr_term",
    "attr_splat_expr_term",
    "full_splat_expr_term",
    "braces_index",
    "short_index",
    "get_attr",
    "attr_splat",
    "full_splat",
    "for_tuple_expr",
    "for_object_expr",
    "for_intro",
    "for_cond",
)

MAX_EVAL_DEPTH = 100
MAX_FOR_ITEMS = 5000
MAX_EXPRESSION_STEPS = 200_000  # nodes evaluated for one top-level expression
MAX_LOOP_STEPS = 3_000_000  # nodes evaluated inside `for` loops in one scan
MAX_COMPUTED = 50_000_000  # characters (or tenths of list elements) of large computed values in one scan
_TRAVERSALS = frozenset({"index_expr_term", "get_attr_expr_term", "attr_splat_expr_term", "full_splat_expr_term"})
_NAME_NODES = frozenset({"identifier", "keyword", "literal_value"})
_PER_INSTANCE = frozenset({"each", "count", "self", "terraform"})
_CHEAP_FUNCTIONS = frozenset({"element", "length", "lookup", "nonsensitive", "one", "sensitive"})
_NEVER_THE_SAME = frozenset({"bcrypt", "plantimestamp", "timestamp", "uuid"})  # another result at every call

# ("attr", name) | ("index", value) | ("splat", None) for `[*]`, which takes every later step along |
# ("splat", "attr") for `.*`, which takes the attribute names that follow and nothing else
Accessor = tuple[str, Any]


class Instance(Unknown):
    """A whole resource, data source or module: nothing to compare, but its attributes can be read."""

    __slots__ = ("read",)

    def __init__(self, reason: str, read: Callable[[list[Accessor]], Any], ref: str | None = None) -> None:
        super().__init__(reason, ref=ref)
        self.read = read


class PerInstance:
    """`each` and `count` in a block, or the iterator of a `dynamic` block, for all instances at once.

    `refs` are the resources the collection refers to; they count for a value that does not say
    itself where it comes from.
    """

    __slots__ = ("fields", "refs")

    def __init__(self, fields: dict[str, Any], refs: list[str]) -> None:
        self.fields = fields
        self.refs = refs


class Resolver(Protocol):
    """Name resolution supplied by the module that owns the expression."""

    def variable(self, name: str) -> Any: ...

    def local(self, name: str) -> Any: ...

    def resource(self, type_name: str, name: str, accessors: list[Accessor]) -> Any: ...

    def data(self, type_name: str, name: str, accessors: list[Accessor]) -> Any: ...

    def module_output(self, module: str, accessors: list[Accessor]) -> Any: ...

    def path(self, which: str) -> Any: ...

    def read_file(self, path: Any) -> Any: ...

    def note(self, refs: list[str]) -> None: ...


# --------------------------------------------------------------------------- tree helpers


def meaningful_trees(node: Tree) -> list[Tree]:
    """Child trees of a node without newline/comment nodes. Kept on the node: loops ask again and again."""
    found: list[Tree] | None = getattr(node, "_meaningful", None)
    if found is None:
        found = [c for c in node.children if isinstance(c, Tree) and c.data != "new_line_or_comment"]
        node._meaningful = found  # type: ignore[attr-defined]  # a parse tree is never changed
    return found


def unwrap_term(node: Tree) -> Tree:
    """Strip `expr_term` wrappers (including parentheses) around a single expression."""
    current = node
    for _ in range(MAX_EVAL_DEPTH):
        if current.data != "expr_term":
            break
        inner = meaningful_trees(current)
        if len(inner) != 1:
            break
        current = inner[0]
    return current


def _name_text(node: Tree) -> str:
    return str(node.children[0])


def static_name(node: Tree) -> str | None:
    """The identifier text when the expression is a bare name, else None."""
    inner = unwrap_term(node)
    return _name_text(inner) if inner.data in _NAME_NODES else None


def static_reference(node: Tree) -> str | None:
    """`aws` or `aws.west`, written as a name or (the old way) as a text; None for anything else."""
    inner = unwrap_term(node)
    if inner.data != "get_attr_expr_term":
        return static_name(inner) or static_string(inner)
    front, *steps = meaningful_trees(inner)
    name = static_name(front)
    names = [_name_text(part) for step in steps if step.data == "get_attr" for part in meaningful_trees(step)]
    return ".".join([name, *names]) if name is not None and len(names) == len(steps) else None


def static_string(node: Tree) -> str | None:
    """The text of a quoted string without interpolation, else None."""
    inner = unwrap_term(node)
    if inner.data != "string":
        return None
    pieces: list[str] = []
    for child in inner.children:
        if isinstance(child, Token):
            continue
        part = child.children[0]
        if not isinstance(part, Token):
            return None
        pieces.append(_literal_piece(part))
    return "".join(pieces)


def static_key(key_node: Tree) -> str | None:
    """Key of an `object_elem` when it is a bare name, a number or a plain string.

    A name in parentheses is an expression: `{ (k) = 1 }` has the value of `k` as its key.
    """
    target = key_node.children[0] if key_node.data == "object_elem_key" else key_node
    if not isinstance(target, Tree):
        return str(target)
    inner = unwrap_term(target)
    if inner.data in _NAME_NODES:
        in_parentheses = any(isinstance(c, Token) and c.type == "LPAR" for c in target.children)
        return None if in_parentheses else _name_text(inner)
    if inner.data in {"int_lit", "float_lit"}:
        return _name_text(inner)
    return static_string(inner)


def _literal_piece(token: Token) -> str:
    text = str(token)
    if token.type == "STRING_CHARS":
        return str(process_escape_sequences(text))
    if token.type in {"ESCAPED_INTERPOLATION", "ESCAPED_DIRECTIVE"}:
        return text[1:]
    return text


_HEREDOC = re.compile(r"<<(-?)[^\W\d][\w.-]*[ \t]*\r?\n")


def heredoc_body(token_text: str) -> str:
    """The text between a heredoc marker and its terminator (indentation trimmed for `<<-`)."""
    match = _HEREDOC.match(token_text)
    if match is None:
        return token_text
    text = token_text.rstrip()
    end = text.rfind("\n")  # the last line is the terminator
    if end < match.end():
        return ""
    body = text[match.end() : end].removesuffix("\r")
    if match[1]:
        lines = body.split("\n")
        indents = [len(line) - len(line.lstrip(" \t")) for line in lines if line.strip()]
        cut = min(indents, default=0)
        body = "\n".join(line[cut:] for line in lines)
    return body + "\n"


def parse_hcl(text: str, *, rewritten: bool = False) -> Tree:
    """The parse tree of a file, also of valid files that python-hcl2 cannot read as they are.

    A text the library refuses is spelt differently and read again. When that does not help either,
    the first error is the one that is raised: it names a place in the text as it is written.
    """
    first: Exception | None = None
    if not rewritten:
        try:
            return hcl2.parses_to_tree(text)
        except RecursionError:
            raise
        except Exception as exc:  # any parser failure: the second spelling decides
            first = exc
    other, names = rewrite(text)
    if first is not None and other == text:
        raise first
    try:
        tree = hcl2.parses_to_tree(other)
    except Exception:
        if first is not None:
            raise first from None
        raise
    restore(tree, names)
    return tree


@lru_cache(maxsize=2048)
def parse_expression(text: str) -> Tree | None:
    """Parse a stand-alone expression (used for `${...}` inside heredocs and JSON-in-heredoc)."""
    try:
        tree = parse_hcl(f"cs_expr = {text}\n")
    except Exception:  # any parser failure simply means "not an expression we understand"
        return None
    for child in tree.children[0].children:
        if isinstance(child, Tree) and child.data == "attribute":
            parts = meaningful_trees(child)
            return parts[-1] if len(parts) >= 2 else None
    return None


# --------------------------------------------------------------------------- value helpers


def _error(reason: str) -> Unknown:
    return Unknown(reason, error=True)


def spelled(name: str | None, accessors: Sequence[Accessor]) -> str | None:
    """`name` with the steps behind it, the same for the same value; None when a step says nothing."""
    for kind, arg in accessors:
        step = identity(arg)
        if name is None or kind == "splat" or step is None:
            return None
        name += f"[{step}]"
    return name


def apply_accessors(value: Any, accessors: Sequence[Accessor]) -> Any:
    """Apply `.attr`, `[index]` and splat steps to a value."""
    steps = list(accessors)
    for position, (kind, arg) in enumerate(steps):
        if isinstance(value, Unknown) and value.options is not None:
            rest = steps[position:]
            found = one_of([apply_accessors(option, rest) for option in value.options], value.reason)
            return named(found, spelled(value.origin, rest), value.every)
        if kind == "splat":
            return _splat(value, steps[position + 1 :], only_names=arg == "attr")
        if kind == "attr":
            value = _single(value, arg)
        if isinstance(value, Instance):
            return value.read(steps[position:])
        value = _attribute(value, arg) if kind == "attr" else _indexed(value, arg)
        if isinstance(value, Unknown) and value.error:
            return value
    return value


def _splat(value: Any, rest: list[Accessor], *, only_names: bool) -> Any:
    after: list[Accessor] = []
    if only_names:
        end = next((i for i, step in enumerate(rest) if step[0] != "attr"), len(rest))
        rest, after = rest[:end], rest[end:]
    if isinstance(value, Unknown) and not isinstance(value, Instance):
        return _inside(value, None)  # not even the number of elements is known
    items = value if isinstance(value, list) else [] if value is None else [value]
    kind = "list" if kind_of(value) in {"list", "set"} else "tuple"
    return apply_accessors(make_list([apply_accessors(item, rest) for item in items], kind, sure_of(value)), after)


def _single(value: Any, name: str) -> Any:
    """What an attribute name behind a list or map means, where Terraform wants an index first.

    A single nested block is read like an object, and the instances of a resource are all alike.
    """
    if isinstance(value, list) and value and (isinstance(value[0], Instance) or len(value) == 1):
        return value[0] if isinstance(value[0], Instance | dict) else value
    if isinstance(value, dict) and value and name not in value:
        first = next(iter(value.values()))
        return first if isinstance(first, Instance) else value
    return value


def _size(value: Any) -> int:
    """About how many characters a computed value holds, not counting what it only refers to."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, Unknown):
        return sum(map(_size, value.options or ())) + sum(map(len, filter(None, value.parts or ())))
    return 10 * len(value) if isinstance(value, list | dict) else 0


def _inside(value: Unknown, step: Accessor | None) -> Unknown:
    """Something inside a value that is not known."""
    if value.partial is None and value.origin is None:
        return value
    origin = spelled(value.origin, [step]) if step is not None else None
    if value.partial is None:
        return value.but(origin=origin)
    return Unknown(value.reason, ref=value.ref, error=value.error, every=value.every, origin=origin)


def _attribute(value: Any, name: str) -> Any:
    if isinstance(value, Unknown):
        if isinstance(value.partial, dict) and name in value.partial:
            return value.partial[name]
        return _inside(value, ("attr", name))
    if not isinstance(value, dict):
        return _error(f"cannot read attribute {name!r}")
    return value[name] if name in value else _error(f"no attribute {name!r}")


def _indexed(value: Any, index: Any) -> Any:
    if isinstance(value, Unknown):
        return _attribute(value, index) if isinstance(index, str) else _inside(value, ("index", index))
    if is_unknown(index):
        if index.error:
            return index
        if isinstance(value, dict) or (isinstance(value, list) and not is_open(value)):
            return one_of(value.values() if isinstance(value, dict) else value, f"index is unknown ({index.reason})")
        return unknown_position(value) if isinstance(value, list) else _error("value cannot be indexed")
    if isinstance(value, list) and kind_of(value) != "set":
        place = to_number(index)
        if place is None or place != int(place) or place < 0:
            return _error(f"index {index!r} is no position")
        sure = sure_of(value)
        if sure is not None and place >= sure:
            return unknown_position(value)
        return value[int(place)] if place < len(value) else _error(f"index {index!r} is out of range")
    if isinstance(value, dict):
        key = to_text(index)
        return value[key] if key is not None and key in value else _error(f"no key {index!r}")
    return _error("value cannot be indexed")


def _refs_in(value: Any, budget: int = 1000) -> list[str]:
    """The resources that the unknown parts of a value belong to."""
    refs: dict[str, None] = {}
    pending = [value]
    while pending and budget > 0:
        budget -= 1
        current = pending.pop()
        if isinstance(current, Unknown):
            if current.ref is not None:
                refs[current.ref] = None
            pending.extend(current.options or ())
        elif isinstance(current, dict):
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return sorted(refs)


def _matching_brace(text: str, start: int) -> int:
    """Index of the `}` closing a `${`/`%{` opened just before `start`, or -1."""
    depth = 1
    index = start
    length = len(text)
    while index < length:
        char = text[index]
        if char == '"':
            index += 1
            while index < length and text[index] != '"':
                if text[index] == "\\":
                    index += 1
                elif text.startswith("${", index):
                    end = _matching_brace(text, index + 2)
                    if end < 0:
                        return -1
                    index = end
                index += 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


_TEMPLATE_MARK = re.compile(r"\$\$\{|%%\{|\$\{|%\{")


# --------------------------------------------------------------------------- evaluator


class ExpressionTooDeep(Exception):
    """Raised at the nesting limit so that the whole expression becomes one Unknown."""


class ExpressionTooExpensive(ExpressionTooDeep):
    """Raised when an expression, or the loops of a whole scan, use up their work budget."""


TOO_DEEP = "expression is nested too deeply to evaluate"
TOO_EXPENSIVE = "expression takes too much work to evaluate"


class Budget:
    """Work counters shared by every evaluation of one scan.

    A scanned file is untrusted: nested `for` expressions over large ranges would otherwise keep
    the evaluator busy for minutes. `expression_steps` counts the nodes evaluated for the current
    expression, `loop_steps` the nodes evaluated inside `for` loops during the whole scan. When the
    loops have used up their share, only expressions with a loop become unknown.
    """

    __slots__ = ("computed", "expression_steps", "loop_depth", "loop_steps")

    def __init__(self) -> None:
        self.computed = 0
        self.expression_steps = 0
        self.loop_depth = 0
        self.loop_steps = 0


class Evaluator:
    """Evaluates one expression tree against a resolver and optional local bindings."""

    def __init__(
        self,
        resolver: Resolver,
        bindings: dict[str, Any] | None = None,
        depth: int = 0,
        budget: Budget | None = None,
    ) -> None:
        self.resolver = resolver
        self.bindings = bindings or {}
        self._depth = depth
        shared = budget if budget is not None else getattr(resolver, "budget", None)
        self._budget: Budget = shared if isinstance(shared, Budget) else Budget()

    def eval(self, node: Tree | Token) -> Any:
        if isinstance(node, Token):
            return Unknown(f"unexpected token {node.type}")
        budget = self._budget  # what `_charge(1)` does, written out: this runs for every node of a loop
        budget.expression_steps += 1
        if budget.loop_depth:
            budget.loop_steps += 1
            if budget.loop_steps > MAX_LOOP_STEPS:
                raise ExpressionTooExpensive
        if budget.expression_steps > MAX_EXPRESSION_STEPS:
            raise ExpressionTooExpensive
        self._depth += 1
        try:
            if self._depth > MAX_EVAL_DEPTH:
                raise ExpressionTooDeep
            handler = _HANDLERS.get(str(node.data))
            if handler is None:
                return Unknown(f"expression form {node.data!s} is not evaluated")
            return handler(self, node)
        finally:
            self._depth -= 1

    def _charge(self, steps: int) -> None:
        budget = self._budget
        budget.expression_steps += steps
        if budget.loop_depth:
            budget.loop_steps += steps
            if budget.loop_steps > MAX_LOOP_STEPS:
                raise ExpressionTooExpensive
        if budget.expression_steps > MAX_EXPRESSION_STEPS:
            raise ExpressionTooExpensive

    def _made(self, value: Any) -> Any:
        """A computed text or list. Large ones are counted: thousands of them would fill the memory."""
        size = _size(value)
        if size > 1000:
            self._budget.computed += size
            if self._budget.computed > MAX_COMPUTED:
                raise ExpressionTooExpensive
        return value

    # ---- terms

    def _expr_term(self, node: Tree) -> Any:
        inner = meaningful_trees(node)
        if len(inner) != 1:
            return Unknown("unsupported expression term")
        return self.eval(inner[0])

    def _identifier(self, node: Tree) -> Any:
        return self._resolve(_name_text(node), [])

    def _literal(self, node: Tree) -> Any:
        token = node.children[0]
        kind = getattr(token, "type", "")
        if kind == "TRUE":
            return True
        if kind == "FALSE":
            return False
        return None

    def _number(self, node: Tree) -> Any:
        return read_number(str(node.children[0]))

    def _string(self, node: Tree) -> Any:
        parts: list[Any] = []
        directives = False
        for child in node.children:
            if isinstance(child, Token):
                continue
            piece = child.children[0]
            if isinstance(piece, Token):
                parts.append(_literal_piece(piece))
            elif piece.data == "interpolation":
                inner = meaningful_trees(piece)
                parts.append(self.eval(inner[0]) if inner else Unknown("empty interpolation"))
            else:
                directives = True
        if directives:
            return Unknown("string uses template directives", seen=tuple(parts))
        return self._made(join_template(parts)) if len(parts) > 1 else join_template(parts) if parts else ""

    def _heredoc(self, node: Tree) -> Any:
        return self.eval_template(heredoc_body(str(node.children[0])))

    def eval_template(self, text: str) -> Any:
        """Evaluate `${...}` sequences inside free text (heredoc bodies)."""
        if "${" not in text and "%{" not in text:
            return text
        parts: list[Any] = []
        position = 0
        trim = False  # `~}` takes the blanks that follow away, `${~` those before it
        for match in _TEMPLATE_MARK.finditer(text):
            if match.start() < position:
                continue
            mark = match.group()
            literal = text[position : match.start()]
            literal = literal.lstrip() if trim else literal
            trim = False
            if len(mark) == 3:  # $${ or %%{ : an escaped literal
                parts += [literal, mark[1:]]
                position = match.end()
                continue
            end = _matching_brace(text, match.end())
            if end < 0 or mark == "%{":
                return Unknown("template could not be evaluated", seen=(text,))
            inside = text[match.end() : end].strip()
            if inside.startswith("~"):
                inside, literal = inside[1:], literal.rstrip()
            if inside.endswith("~"):
                inside, trim = inside[:-1], True
            expression = parse_expression(f"({inside})") if "\n" in inside else parse_expression(inside.strip())
            parts += [literal, self.eval(expression) if expression is not None else Unknown("unparsed interpolation")]
            position = end + 1
        parts.append(text[position:].lstrip() if trim else text[position:])
        return self._made(join_template([p for p in parts if not (isinstance(p, str) and p == "")] or [""]))

    def _tuple(self, node: Tree) -> Any:
        return [self.eval(item) for item in meaningful_trees(node)]

    def _object(self, node: Tree) -> Any:
        result: dict[str, Any] = {}
        unknown: Unknown | None = None
        for element in node.children:
            if not (isinstance(element, Tree) and element.data == "object_elem"):
                continue
            key_node = element.children[0]
            values = meaningful_trees(element)
            key: Any = static_key(key_node) if isinstance(key_node, Tree) else str(key_node)
            if key is None and isinstance(key_node, Tree):
                found = self.eval(key_node.children[0])
                if isinstance(found, Unknown):
                    unknown = found
                    self.eval(values[-1])
                    continue
                key = to_text(found)
            if key is None:
                return _error("object has a key that is no text")
            result[key] = self.eval(values[-1])
        if unknown is not None:
            reason = f"object has a key that is not known statically ({unknown.reason})"
            return Unknown(reason, partial=result, error=unknown.error)
        return result

    # ---- operators

    def _conditional(self, node: Tree) -> Any:
        parts = meaningful_trees(node)
        if len(parts) != 3:
            return Unknown("unsupported conditional")
        condition = self.eval(parts[0])
        if isinstance(condition, Unknown):
            if condition.error:
                return condition
            ways = [self.eval(parts[1]), self.eval(parts[2])]
            origin = identity([condition, *ways])
            return named(one_of(ways, f"condition is unknown ({condition.reason})"), origin and f"either {origin}")
        truth = to_bool(condition)
        if truth is None:
            return _error("condition is not a boolean")
        return self.eval(parts[1] if truth else parts[2])

    def _binary(self, node: Tree) -> Any:
        parts = meaningful_trees(node)
        if len(parts) != 2:
            return Unknown("unsupported operation")
        term = meaningful_trees(parts[1])
        if len(term) != 2 or not term[0].children:
            return Unknown("unsupported operation")
        operator = getattr(term[0].children[0], "type", "")
        left = self.eval(parts[0])
        if operator in {"DOUBLE_AMP", "DOUBLE_PIPE"}:
            return self._logical(operator, left, term[1])
        right = self.eval(term[1])
        if type(left) in _PLAIN_NUMBERS and type(right) in _PLAIN_NUMBERS and operator in _ARITHMETIC:
            try:  # the common case inside loops, without the checks for unknown parts
                return bounded(_ARITHMETIC[operator](left, right))
            except ArithmeticError:
                return _error("arithmetic could not be evaluated")
        failed = next((side for side in (left, right) if contains_error(side)), None)
        if failed is not None:
            return failed if is_unknown(failed) else _error("operand has a part that cannot be evaluated")
        if operator in {"DOUBLE_EQ", "NEQ"}:
            same = equal(left, right)
            if same is None:
                return Unknown("comparison with something unknown")
            return same is (operator == "DOUBLE_EQ")
        if is_unknown(left) or is_unknown(right):
            return Unknown(f"operand is unknown ({(left if is_unknown(left) else right).reason})")
        one, other = to_number(left), to_number(right)
        if one is None or other is None:
            return _error("operator needs numbers")
        try:
            return bounded(_ARITHMETIC[operator](one, other))
        except (KeyError, ArithmeticError):
            return _error("arithmetic could not be evaluated")

    def _logical(self, operator: str, left: Any, right_node: Tree) -> Any:
        decided = operator == "DOUBLE_PIPE"  # `true || x` is true, `false && x` is false
        if isinstance(left, Unknown) and left.error:
            return left
        left_bool = None if is_unknown(left) else to_bool(left)
        if left_bool is decided:
            return decided
        right = self.eval(right_node)
        right_bool = None if is_unknown(right) else to_bool(right)
        if right_bool is decided:
            return decided
        if is_unknown(left) or is_unknown(right):
            first = left if is_unknown(left) else right
            return Unknown(f"operand is unknown ({first.reason})", error=is_unknown(right) and right.error)
        if left_bool is None or right_bool is None:
            return _error("logical operator needs booleans")
        return (left_bool or right_bool) if decided else (left_bool and right_bool)

    def _unary(self, node: Tree) -> Any:
        operator = getattr(node.children[0], "type", "")
        operands = meaningful_trees(node)
        if not operands:
            return Unknown("unsupported operation")
        value = self.eval(operands[0])
        if isinstance(value, Unknown):
            return Unknown(f"operand is unknown ({value.reason})", error=value.error)
        if operator == "MINUS":
            number = to_number(value)
            return _error("operator needs a number") if number is None else -number
        truth = to_bool(value)
        return _error("operator needs a boolean") if truth is None or operator != "NOT" else not truth

    # ---- functions

    def _function(self, node: Tree) -> Any:
        names = [_name_text(c) for c in node.children if isinstance(c, Tree) and c.data == "identifier"]
        arguments = next((c for c in node.children if isinstance(c, Tree) and c.data == "arguments"), None)
        nodes = meaningful_trees(arguments) if arguments is not None else []
        name = names[0] if len(names) == 1 else ""
        if name == "try":
            return self._try(nodes)
        args = [self.eval(item) for item in nodes]
        if not name:
            return Unknown("provider-defined functions are not evaluated", seen=tuple(args))
        if name == "can":
            if len(args) != 1:
                return _error("can() takes one argument")
            if contains_error(args[0]):
                return False
            return Unknown(f"can() of an unknown value ({args[0].reason})") if is_unknown(args[0]) else True
        expand = arguments is not None and any(
            isinstance(c, Token) and c.type == "ELLIPSIS" for c in arguments.children
        )
        if expand and args:
            last = args.pop()
            if is_unknown(last) or is_open(last):
                unknown = last if is_unknown(last) else unknown_position(last)
                reason = f"{name}() with an unknown list of arguments ({unknown.reason})"
                return Unknown(reason, ref=unknown.ref, error=unknown.error, seen=(*args, last))
            if not isinstance(last, list):
                return _error("argument expansion needs a list")
            args.extend(last)
        if name in {"file", "filebase64"}:
            if len(args) == 1 and isinstance(args[0], Unknown) and args[0].error:
                return args[0]
            return (
                self.resolver.read_file(args[0])
                if len(args) == 1 and name == "file"
                else Unknown(f"{name}() is not evaluated")
            )
        if name not in _CHEAP_FUNCTIONS:
            size = sum(weigh(arg) for arg in args if isinstance(arg, list | dict))
            self._charge(size)
            if size > MAX_ITEMS:
                return Unknown(f"{name}() has an argument that is too large to compute with")
        result = self._made(call_function(name, args))
        if isinstance(result, Unknown) and name not in _NEVER_THE_SAME:
            origin = identity(args)
            every = any(isinstance(arg, Unknown) and arg.every for arg in args)
            return named(result, origin and f"{name}({origin})", every)
        return result

    def _try(self, nodes: list[Tree]) -> Any:
        """The first argument that Terraform can evaluate. What only ConfigSentry cannot ends the search."""
        result: Any = _error("try() has no arguments")
        for item in nodes:
            result = self.eval(item)
            if not contains_error(result):
                return result
        return result if is_unknown(result) else _error("try() has no argument that can be evaluated")

    # ---- traversals and names

    def _traversal(self, node: Tree) -> Any:
        steps: list[tuple[str, Any]] = []
        current = node
        for _ in range(4 * MAX_EVAL_DEPTH):
            if current.data == "expr_term":
                inner = meaningful_trees(current)
                if len(inner) == 1 and inner[0].data in _TRAVERSALS:
                    current = inner[0]
                    continue
                break
            if current.data not in _TRAVERSALS:
                break
            trees = meaningful_trees(current)
            if len(trees) != 2:
                return Unknown("unsupported attribute access")
            steps[0:0] = self._steps_of(trees[1])
            current = trees[0]
        else:
            return Unknown("attribute access is nested too deeply")
        accessors: list[Accessor] = []
        for kind, arg in steps:
            accessors.append((kind, self.eval(arg) if kind == "index" and isinstance(arg, Tree) else arg))
        root = unwrap_term(current)
        if root.data in _NAME_NODES and root.data != "literal_value":
            return self._resolve(_name_text(root), accessors)
        return apply_accessors(self.eval(current), accessors)

    def _steps_of(self, node: Tree) -> list[tuple[str, Any]]:
        kind = str(node.data)
        if kind == "get_attr":
            names = meaningful_trees(node)
            return [("attr", _name_text(names[0]))] if names else []
        if kind == "braces_index":
            inner = meaningful_trees(node)
            return [("index", inner[0])] if inner else []
        if kind == "short_index":
            numbers = [c for c in node.children if isinstance(c, Token) and c.type == "INT_LITERAL"]
            return [("index", read_number(str(numbers[0])))] if numbers else []
        if kind in {"attr_splat", "full_splat"}:
            steps: list[tuple[str, Any]] = [("splat", "attr" if kind == "attr_splat" else None)]
            for child in meaningful_trees(node):
                steps.extend(self._steps_of(child))
            return steps
        return []

    def _resolve(self, name: str, accessors: list[Accessor]) -> Any:
        if name in self.bindings:
            bound = self.bindings[name]
            if not isinstance(bound, PerInstance):
                return apply_accessors(bound, accessors) if accessors else bound
            value = apply_accessors(bound.fields, accessors)
            self.resolver.note(_refs_in(value) or (bound.refs if is_unknown(value) else []))
            return value
        first = accessors[0] if accessors else None
        named = first is not None and first[0] == "attr"
        if name == "var":
            if not named:
                return Unknown("var needs a variable name")
            return apply_accessors(self.resolver.variable(str(accessors[0][1])), accessors[1:])
        if name == "local":
            if not named:
                return Unknown("local needs a name")
            return apply_accessors(self.resolver.local(str(accessors[0][1])), accessors[1:])
        if name == "module":
            if not named:
                return Unknown("module needs a name")
            return self.resolver.module_output(str(accessors[0][1]), accessors[1:])
        if name == "data":
            if len(accessors) < 2 or not named or accessors[1][0] != "attr":
                return Unknown("data source reference is incomplete")
            return self.resolver.data(str(accessors[0][1]), str(accessors[1][1]), accessors[2:])
        if name == "path":
            return self.resolver.path(str(accessors[0][1])) if named else Unknown("path needs a name")
        if name in _PER_INSTANCE:
            return Unknown(f"{name}.* is only known per instance or at apply time")
        if not named:
            return _error(f"name {name!r} is not defined")
        return self.resolver.resource(name, str(accessors[0][1]), accessors[1:])

    # ---- for expressions

    def _for_parts(self, node: Tree) -> tuple[list[str], Tree | None, list[Tree], Tree | None]:
        intro = next((c for c in node.children if isinstance(c, Tree) and c.data == "for_intro"), None)
        condition = next((c for c in node.children if isinstance(c, Tree) and c.data == "for_cond"), None)
        body = [c for c in meaningful_trees(node) if c.data not in {"for_intro", "for_cond"}]
        if intro is None:
            return [], None, body, None
        names = [_name_text(c) for c in intro.children if isinstance(c, Tree) and c.data == "identifier"]
        sources = [c for c in meaningful_trees(intro) if c.data != "identifier"]
        cond_expr = meaningful_trees(condition)[0] if condition is not None and meaningful_trees(condition) else None
        return names, (sources[-1] if sources else None), body, cond_expr

    def _for_items(self, names: list[str], source: Tree | None) -> Any:
        """`(key, value)` pairs, and how many of them stand for exactly one element (None: all)."""
        if not names or source is None:
            return Unknown("unsupported for expression")
        collection = self.eval(source)
        if isinstance(collection, Unknown):
            reason = f"for expression over an unknown collection ({collection.reason})"
            return Unknown(reason, ref=collection.ref, error=collection.error, seen=collection.seen)
        if not isinstance(collection, list | dict):
            return _error("for expression needs a list or a map")
        if len(collection) > MAX_FOR_ITEMS:
            return Unknown("collection is too large to expand")
        return entries(collection), sure_of(collection)

    def _scope(self, names: list[str], key: Any, value: Any) -> Evaluator:
        extra = {names[0]: key, names[1]: value} if len(names) >= 2 else {names[0]: value}
        return Evaluator(self.resolver, {**self.bindings, **extra}, self._depth, self._budget)

    def _kept(self, scope: Evaluator, condition: Tree | None) -> Any:
        """The answer of the `if` of a for expression: true, false or Unknown."""
        if condition is None:
            return True
        keep = scope.eval(condition)
        truth = keep if is_unknown(keep) else to_bool(keep)
        return _error("the condition of a for expression is not a boolean") if truth is None else truth

    def _for_tuple(self, node: Tree) -> Any:
        names, source, body, condition = self._for_parts(node)
        found = self._for_items(names, source)
        if is_unknown(found) or not body:
            return found if is_unknown(found) else Unknown("unsupported for expression")
        pairs, certain = found
        out: list[Any] = []
        sure: int | None = None
        self._budget.loop_depth += 1
        try:
            for position, (key, value) in enumerate(pairs):
                scope = self._scope(names, key, value)
                keep = self._kept(scope, condition)
                if keep is False:
                    continue
                item = scope.eval(body[0])
                if certain is not None and position >= certain:
                    sure = len(out) if sure is None else sure
                    if isinstance(value, Unknown) and not is_unknown(item):  # any number of them, also none
                        item = Unknown(value.reason, ref=value.ref, seen=(item,))
                if isinstance(keep, Unknown):  # the element may be missing, and then the others move up
                    if keep.error:
                        return keep
                    sure = len(out) if sure is None else sure
                    item = Unknown(f"element that may be left out ({keep.reason})", seen=(item,))
                out.append(item)
        finally:
            self._budget.loop_depth -= 1
        return make_list(out, "tuple", sure)

    def _for_object(self, node: Tree) -> Any:
        names, source, body, condition = self._for_parts(node)
        found = self._for_items(names, source)
        if is_unknown(found) or len(body) < 2:
            return found if is_unknown(found) else Unknown("unsupported for expression")
        pairs, certain = found
        grouped = any(isinstance(c, Token) and c.type == "ELLIPSIS" for c in node.children)
        out: dict[str, Any] = {}
        unknown: Unknown | None = None if certain is None else Unknown("elements that are not known")
        self._budget.loop_depth += 1
        try:
            for key, value in pairs:
                scope = self._scope(names, key, value)
                keep = self._kept(scope, condition)
                if keep is False:
                    continue
                out_key = keep if is_unknown(keep) else scope.eval(body[0])
                if isinstance(out_key, Unknown):  # keys are unique, so the others are not affected
                    unknown = out_key
                    continue
                text = to_text(out_key)
                if text is None:
                    return _error("for expression produces a key that is no text")
                item = scope.eval(body[1])
                if grouped:
                    out.setdefault(text, []).append(item)
                else:
                    out[text] = item
        finally:
            self._budget.loop_depth -= 1
        if unknown is not None:
            reason = f"for expression with keys that are not known statically ({unknown.reason})"
            return Unknown(reason, ref=unknown.ref, error=unknown.error, partial=None if grouped else out)
        return out


def _divide(left: Any, right: Any) -> Any:
    if isinstance(left, int) and isinstance(right, int) and left % right == 0:
        return left // right
    return left / right


def _remainder(left: Any, right: Any) -> Any:
    """Terraform's `%` has the sign of the left number."""
    rest = abs(left) % abs(right)
    return -rest if left < 0 else rest


_PLAIN_NUMBERS = (int, float)  # by type, so that a truth value is not one
_ARITHMETIC: dict[str, Callable[[Any, Any], Any]] = {
    "LT": lambda a, b: a < b,
    "GT": lambda a, b: a > b,
    "LEQ": lambda a, b: a <= b,
    "GEQ": lambda a, b: a >= b,
    "PLUS": lambda a, b: a + b,
    "MINUS": lambda a, b: a - b,
    "ASTERISK": lambda a, b: a * b,
    "SLASH": _divide,
    "PERCENT": _remainder,
}

_HANDLERS: dict[str, Callable[[Evaluator, Tree], Any]] = {
    "expr_term": Evaluator._expr_term,
    "identifier": Evaluator._identifier,
    "keyword": Evaluator._identifier,
    "literal_value": Evaluator._literal,
    "int_lit": Evaluator._number,
    "float_lit": Evaluator._number,
    "string": Evaluator._string,
    "heredoc_template": Evaluator._heredoc,
    "heredoc_template_trim": Evaluator._heredoc,
    "tuple": Evaluator._tuple,
    "object": Evaluator._object,
    "conditional": Evaluator._conditional,
    "binary_op": Evaluator._binary,
    "unary_op": Evaluator._unary,
    "function_call": Evaluator._function,
    "index_expr_term": Evaluator._traversal,
    "get_attr_expr_term": Evaluator._traversal,
    "attr_splat_expr_term": Evaluator._traversal,
    "full_splat_expr_term": Evaluator._traversal,
    "for_tuple_expr": Evaluator._for_tuple,
    "for_object_expr": Evaluator._for_object,
}


# --------------------------------------------------------------------------- stand-alone use


class _VariablesOnly:
    """Resolver that knows a dict of variables and nothing else (tests, simple callers)."""

    def __init__(self, variables: dict[str, Any]) -> None:
        self._variables = variables

    def variable(self, name: str) -> Any:
        if name in self._variables:
            return self._variables[name]
        return Unknown(f"variable {name!r} has no value")

    def local(self, name: str) -> Any:
        return Unknown(f"local.{name} is not defined")

    def resource(self, type_name: str, name: str, accessors: list[Accessor]) -> Any:
        return Unknown(f"{type_name}.{name} is known only after apply", ref=f"{type_name}.{name}")

    def data(self, type_name: str, name: str, accessors: list[Accessor]) -> Any:
        return Unknown(f"data.{type_name}.{name} is read at plan time", ref=f"data.{type_name}.{name}")

    def module_output(self, module: str, accessors: list[Accessor]) -> Any:
        return Unknown(f"module.{module} is not available")

    def path(self, which: str) -> Any:
        return Unknown(f"path.{which} is not available")

    def read_file(self, path: Any) -> Any:
        return Unknown("file() is not evaluated here")

    def note(self, refs: list[str]) -> None:
        """Nobody asks for the references of a stand-alone expression."""


def evaluate_text(expression: str, variables: dict[str, Any] | None = None) -> Any:
    """Parse and evaluate one expression given as text."""
    tree = parse_expression(expression)
    if tree is None:
        return Unknown("expression could not be parsed", error=True)
    try:
        return Evaluator(_VariablesOnly(variables or {})).eval(tree)
    except ExpressionTooExpensive:
        return Unknown(TOO_EXPENSIVE)
    except (ExpressionTooDeep, RecursionError):
        return Unknown(TOO_DEEP)

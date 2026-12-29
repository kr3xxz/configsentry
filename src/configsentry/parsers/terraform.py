"""Terraform parser: python-hcl2 parse tree -> `Resource` objects.

One directory is one module. Root modules are evaluated with variable defaults and tfvars;
modules called with a local `source` are evaluated once per call with the caller's inputs.
Remote modules are never downloaded; they are reported as not scanned.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from lark import Token, Tree

from configsentry.config import Config
from configsentry.discovery import DiscoveredFile, is_within, matches_skip, read_text
from configsentry.models import Location, MaybeBlock, Notice, Resource, Unknown, is_unknown, join_path
from configsentry.names import MODULE_OUTPUT
from configsentry.parsers.tf_eval import (
    GRAMMAR_RULES_USED,
    TOO_DEEP,
    TOO_EXPENSIVE,
    Accessor,
    Evaluator,
    ExpressionTooDeep,
    ExpressionTooExpensive,
    Instance,
    PerInstance,
    apply_accessors,
    heredoc_body,
    meaningful_trees,
    parse_expression,
    spelled,
    static_key,
    static_name,
    static_reference,
    static_string,
    unwrap_term,
)
from configsentry.parsers.tf_files import (
    Attr,
    Block,
    Body,
    Given,
    Loader,
    ModuleFiles,
    TerraformFile,
    line_of,
    parse_file,
)
from configsentry.parsers.tf_policy import render_policy_document
from configsentry.parsers.tf_types import ANY, Type, convert, read_type
from configsentry.parsers.tf_values import (
    ANY_VALUE,
    MAX_ITEMS,
    Items,
    entries,
    gap,
    identity,
    is_open,
    kind_of,
    named,
    one_of,
    to_bool,
    to_number,
    weigh,
)
from configsentry.sanitize import clean_line

__all__ = ["GRAMMAR_RULES_USED", "TerraformFile", "parse_file", "parse_terraform"]

MAX_MODULE_INSTANCES = 500
MAX_INSTANCES = 200  # instances of one block that are told apart
MAX_DYNAMIC_ITEMS = 1000  # bodies made from one `dynamic` block
MAX_EXPANDED = 20_000  # bodies made from all `dynamic` blocks of a scan
MAX_SIZE = 5_000_000  # values in the attributes of all resources, written out
MAX_LINE_MAP_DEPTH = 40
MAX_FILE_FUNCTION_BYTES = 1024 * 1024
TOO_LARGE = "value is too large to work with"
_META_ARGUMENTS = frozenset({"source", "version", "count", "for_each", "providers", "depends_on"})
_PASS_THROUGH_FUNCTIONS = frozenset({"jsonencode", "tolist", "toset", "tomap", "sensitive", "nonsensitive"})
_AFTER_APPLY = "is known only after apply"
# In the source of a module: `https://oauth2:TOKEN@host/repo.git`, `...?sshkey=KEY`.
_CREDENTIALS = re.compile(r"(?<=://)[^/?#\s]*@|(?<=[?&])(?!ref=|depth=|version=)[^&]*&?")
_JSON_KEY = re.compile(r'[\s{,]*"([^"\\]+)"\s*:')

Reader = Callable[[list[Accessor]], Any]


@dataclass
class _Place:
    """Where the attributes of one resource are written: lines and references by attribute path."""

    file: str
    line_map: dict[str, int] = field(default_factory=dict)
    refs: list[tuple[str, str]] = field(default_factory=list)


# --------------------------------------------------------------------------- module instance


class _Module:
    """One evaluated instance of a module. Implements the `tf_eval.Resolver` protocol.

    Everything is worked out when it is first asked for: a block may refer to one that stands
    further down, and so may a module call.
    """

    def __init__(
        self,
        loader: Loader,
        files: ModuleFiles,
        *,
        module_path: str,
        root: ModuleFiles,
        caller: _Module | None,
        call: Block | None,
        chain: tuple[str, ...],
    ) -> None:
        self.loader = loader
        self.budget = loader.budget
        self.files = files
        self.module_path = module_path
        self.root = root
        self.caller = caller
        self.call = call
        self.chain = chain
        self._busy: set[tuple[str, ...]] = set()
        self._memo: dict[tuple[str, ...], tuple[Any, list[str]]] = {}
        self._scopes: dict[str, dict[str, Any]] = {}
        self.variables = {b.labels[0]: b for b in files.of_type("variable") if b.labels}
        self.outputs = {b.labels[0]: b for b in files.of_type("output") if b.labels}
        self.locals = {name: attr for block in files.of_type("locals") for name, attr in block.body.attrs.items()}
        self.resources = {(b.labels[0], b.labels[1]): b for b in files.of_type("resource") if len(b.labels) >= 2}
        self.datas = {(b.labels[0], b.labels[1]): b for b in files.of_type("data") if len(b.labels) >= 2}
        self.calls = {b.labels[0]: b for b in files.of_type("module") if b.labels}
        self.children: dict[str, _Module | None] = {}
        loader.instances += 1
        loader.visited.add(files.rel)

    # ---- identifiers

    def address(self, local_address: str) -> str:
        return f"{self.module_path}.{local_address}" if self.module_path else local_address

    def resource_id(self, local_address: str) -> str:
        prefix = "" if self.root.rel == "." else f"{self.root.rel}:"
        return clean_line(f"{prefix}{self.address(local_address)}")

    # ---- evaluation plumbing

    def note(self, refs: list[str]) -> None:
        """Remember resources for the expression that is being evaluated, in whichever module it stands."""
        if self.loader.sinks and refs:
            self.loader.sinks[-1].extend(refs)

    def evaluate(self, attr: Attr, bindings: dict[str, Any] | None = None) -> Any:
        """The value of an argument. Whatever happens in one expression, the scan goes on."""
        budget = self.budget
        before = budget.expression_steps, budget.loop_depth
        budget.expression_steps = budget.loop_depth = 0  # every expression has an allowance of its own
        try:
            value = Evaluator(self, bindings).eval(attr.expr)
            if weigh(value) > MAX_ITEMS:
                value = Unknown(TOO_LARGE)
                message = f"'{attr.name}' is too large to work with; it counts as unknown"
                self.loader.gave_up(attr.file, attr.line, message)
        except ExpressionTooExpensive:
            value = Unknown(TOO_EXPENSIVE)
            message = f"'{attr.name}' takes too much work to evaluate; it counts as unknown"
            self.loader.gave_up(attr.file, attr.line, message)
        except (ExpressionTooDeep, RecursionError):
            value = Unknown(TOO_DEEP)
        except Exception as exc:  # a mistake in the evaluator must not cost the findings of all other files
            value = Unknown(f"expression could not be evaluated ({type(exc).__name__})")
            message = f"'{attr.name}' could not be evaluated ({type(exc).__name__}); it counts as unknown"
            self.loader.gave_up(attr.file, attr.line, message)
        finally:
            budget.expression_steps, budget.loop_depth = before
        return value

    def _once(self, key: tuple[str, ...], make: Callable[[], Any]) -> Any:
        """The result of `make`, worked out once. What it refers to is noted every time it is used."""
        if key not in self._memo:
            if key in self._busy:
                return Unknown(f"cyclic reference through {'.'.join(key)}")
            self._busy.add(key)
            sink: list[str] = []
            self.loader.sinks.append(sink)
            try:
                value = make()
            finally:
                self.loader.sinks.pop()
                self._busy.discard(key)
            self._memo[key] = (value, list(dict.fromkeys(sink)))
        value, refs = self._memo[key]
        self.note(refs)
        return value

    def _argument(self, attr: Attr, bindings: dict[str, Any] | None = None) -> Any:
        """The value of an argument of a block or a module call."""
        value = self.evaluate(attr, bindings)
        if isinstance(value, Unknown) and value.error and value.reason.startswith("no attribute"):
            # Valid Terraform can only read an attribute an object does not have when the type
            # declares it optional, and then the value is null.
            return None
        return value

    # ---- instances of a block

    def _instances(self, block: Block, address: str, read: Reader, ref: str | None = None) -> Any:
        """A block as other expressions see it: itself, a list with `count`, a map with `for_each`."""
        several = "count" in block.body.attrs or "for_each" in block.body.attrs
        reader = (lambda steps: _of_one_instance(read(steps))) if several else read
        one = Instance(f"{address} is referenced as a whole object", reader, ref=ref)
        if "count" in block.body.attrs:
            number = to_number(self._count(block, address))
            if number is None:
                return Items([one, gap(one)], sure=1)
            copies = [one] * max(0, min(int(number), MAX_INSTANCES))
            return copies if number <= MAX_INSTANCES else Items([*copies, gap(one)], sure=MAX_INSTANCES)
        if "for_each" in block.body.attrs:
            collection = self._for_each(block, address)
            if isinstance(collection, dict):
                return dict.fromkeys(collection, one)
            if isinstance(collection, list) and all(isinstance(key, str) for key in collection):
                return dict.fromkeys(collection, one)
        return one

    def _count(self, block: Block, address: str) -> Any:
        return self._once(("count", address), lambda: self.evaluate(block.body.attrs["count"]))

    def _for_each(self, block: Block, address: str) -> Any:
        return self._once(("for_each", address), lambda: self.evaluate(block.body.attrs["for_each"]))

    def _has_no_instance(self, block: Block, address: str) -> bool:
        """True when `count` or `for_each` says so. What is not known counts as an instance."""
        self.loader.sinks.append([])
        try:
            if "count" in block.body.attrs:
                return to_number(self._count(block, address)) == 0
            if "for_each" in block.body.attrs:
                collection = self._for_each(block, address)
                return isinstance(collection, list | dict) and not collection
            return False
        finally:
            self.loader.sinks.pop()

    def _scope(self, block: Block, address: str) -> dict[str, Any]:
        """`each` and `count` for the arguments of a block, for all of its instances at once."""
        if address in self._scopes:
            return self._scopes[address]
        self._scopes[address] = {}  # nothing is known while `count` and `for_each` are worked out
        self.loader.sinks.append([])
        try:
            if "count" in block.body.attrs:
                number = self._count(block, address)
                source = identity(number)
                index = Unknown(
                    "count.index is only known per instance", every=True, origin=source and f"count.index of {source}"
                )
                self._scopes[address] = {"count": PerInstance({"index": 0 if to_number(number) == 1 else index}, [])}
            elif "for_each" in block.body.attrs:
                collection = self._for_each(block, address)
                refs = self._memo.get(("for_each", address), (None, []))[1]
                self._scopes[address] = {"each": PerInstance(_each(collection), refs)}
        finally:
            self.loader.sinks.pop()
        return self._scopes[address]

    # ---- Resolver protocol

    def variable(self, name: str) -> Any:
        return self._once(("var", name), lambda: self._variable(name))

    def _variable(self, name: str) -> Any:
        block = self.variables.get(name)
        given, value = self._given(name)
        if block is None:
            undeclared = Unknown(f"variable {name!r} is not declared", error=self.files.complete)
            return value if given else undeclared
        attrs = block.body.attrs
        if given and value is None and "nullable" in attrs and to_bool(self.evaluate(attrs["nullable"])) is False:
            given = False
        if not given:
            if "default" not in attrs:
                return Unknown(f"variable {name!r} has no default value", origin=self.resource_id(f"var.{name}"))
            value = self.evaluate(attrs["default"])
        return convert(value, self._type_of(block))

    def _given(self, name: str) -> tuple[bool, Any]:
        """The value a variable gets from outside the module, and whether there is one."""
        if self.caller is not None and self.call is not None:
            attr = self.call.body.attrs.get(name) if name not in _META_ARGUMENTS else None
            if attr is None:
                return False, None
            return True, self.caller._argument(attr, self.caller._scope(self.call, f"module.{self.call.labels[0]}"))
        if self.root.rel == "." and name in self.loader.variables:
            return True, self.loader.variables[name]  # the value a plan was made with
        value = self.files.values.get(name)
        if value is None:
            return False, None
        return True, value.value if isinstance(value, Given) else self.evaluate(value)

    def _type_of(self, block: Block) -> Type:
        attr = block.body.attrs.get("type")
        return read_type(attr.expr, lambda node: self.evaluate(replace(attr, expr=node))) if attr is not None else ANY

    def local(self, name: str) -> Any:
        attr = self.locals.get(name)
        if attr is None:
            return Unknown(f"local.{name} is not declared", error=self.files.complete)
        return self._once(("local", name), lambda: self.evaluate(attr))

    def resource(self, type_name: str, name: str, accessors: list[Accessor]) -> Any:
        block = self.resources.get((type_name, name))
        address = f"{type_name}.{name}"
        if block is None:
            return Unknown(f"{address} is not declared in this module")
        return self._reference(block, address, lambda steps: self._read(block, address, steps), accessors)

    def data(self, type_name: str, name: str, accessors: list[Accessor]) -> Any:
        block = self.datas.get((type_name, name))
        address = f"data.{type_name}.{name}"
        if block is None:
            return Unknown(f"{address} is not declared in this module")
        return self._reference(block, address, lambda steps: self._read(block, address, steps), accessors)

    def _reference(self, block: Block, address: str, read: Reader, accessors: list[Accessor]) -> Any:
        target = self.resource_id(address)
        self.note([target])
        self.loader.sinks.append([])  # what decides on the number of instances is no reference of the user
        try:
            instances = self._instances(block, address, read, ref=target)
        finally:
            self.loader.sinks.pop()
        return named(apply_accessors(instances, accessors), spelled(target, accessors))

    def module_output(self, module: str, accessors: list[Accessor]) -> Any:
        block = self.calls.get(module)
        if block is None:
            return Unknown(f"module.{module} is not declared", error=self.files.complete)
        self.loader.sinks.append([])
        try:
            instances = self._instances(block, f"module.{module}", lambda steps: self._output(module, steps))
        finally:
            self.loader.sinks.pop()
        value = apply_accessors(instances, accessors)
        if self._child(module) is not None:
            return value
        origin = spelled(self.resource_id(f"module.{module}"), accessors)
        return named(value, origin and f"{MODULE_OUTPUT}{origin}")

    def _output(self, module: str, accessors: list[Accessor]) -> Any:
        """An output of a module call. An index in front selects one of the instances, which are alike."""
        child = self._child(module)
        if child is None:
            return Unknown(f"module.{module} is not scanned, so its outputs are unknown")
        steps = _without_index(accessors)
        if not steps:
            return Unknown(f"module.{module} is referenced as a whole")
        name = str(steps[0][1])
        block = child.outputs.get(name)
        attr = block.body.attrs.get("value") if block is not None else None
        if attr is None:
            return Unknown(f"module.{module} has no output {name!r}", error=child.files.complete)
        return apply_accessors(child._once(("output", name), lambda: child.evaluate(attr)), steps[1:])

    def path(self, which: str) -> Any:
        """`path.*` as Terraform gives it: relative to the root module, never a path of this computer."""
        if which == "module":
            return posixpath.relpath(self.files.rel, self.root.rel)
        return "." if which == "root" else Unknown(f"path.{which} is not known")

    def read_file(self, path: Any) -> Any:
        if not isinstance(path, str):
            return Unknown("file() path is not known statically")
        candidate = Path(path) if os.path.isabs(path) else self.root.directory / path
        if not is_within(candidate, self.loader.base):
            return Unknown("file() path is outside the scan root and is not read")
        real = Path(os.path.realpath(candidate))
        try:
            if not real.is_file() or real.stat().st_size > MAX_FILE_FUNCTION_BYTES:
                return Unknown("file() target is missing or too large")
        except OSError:
            return Unknown("file() target cannot be read")
        text, _ = read_text(real, path, self.loader.config)
        return text if text is not None else Unknown("file() target is not readable text")

    # ---- references to other blocks

    def _read(self, block: Block, address: str, accessors: list[Accessor]) -> Any:
        """An attribute of a resource or data source, as far as the files tell it."""
        target = self.resource_id(address)
        self.note([target])
        steps = _without_index(accessors)
        if not steps:
            whole = f"{address} is referenced as a whole object"
            return Instance(whole, lambda later: self._read(block, address, later), ref=target)
        name = str(steps[0][1])
        ref = None if name in ANY_VALUE else target
        after_apply = Unknown(f"{address}.{name} {_AFTER_APPLY}", ref=ref)
        if address.startswith("data.aws_iam_policy_document.") and name in ("json", "minified_json"):
            return apply_accessors(self._once(("json", address), lambda: self._policy(block, address)), steps[1:])
        attr = block.body.attrs.get(name)
        if attr is not None:
            value = self._attribute(attr, address, self._scope(block, address))
            if value is None:
                return after_apply  # the provider may fill it in
            if isinstance(value, Unknown) and value.ref is None and not value.error and value.options is None:
                value = value.but(ref=ref)
            return apply_accessors(value, steps[1:])
        nested = [b for b in block.body.blocks if name in (b.type, *b.labels[:1]) and (b.type in (name, "dynamic"))]
        if not nested:
            return after_apply
        value = apply_accessors(
            self._once(
                ("blocks", address, name),
                lambda: self._eval_body(Body(blocks=nested), "", self._scope(block, address), _Place("")).get(name, []),
            ),
            steps[1:],
        )
        return after_apply if value is None or (isinstance(value, Unknown) and value.error) else value

    def _attribute(self, attr: Attr, address: str, bindings: dict[str, Any]) -> Any:
        """An argument of a block, worked out once for the block itself and for all who refer to it."""
        return self._once(("attr", address, attr.name), lambda: self._argument(attr, bindings))

    def _policy(self, block: Block, address: str) -> Any:
        return render_policy_document(self._eval_body(block.body, "", self._scope(block, address), _Place("")))

    # ---- body evaluation with line map and references

    def _eval_body(
        self,
        body: Body,
        prefix: str,
        bindings: dict[str, Any],
        place: _Place,
        address: str | None = None,
        depth: int = 0,
    ) -> dict[str, Any]:
        """The attributes of a block. `address` is given for the outermost body of a block."""
        out: dict[str, Any] = {}
        if depth > self.loader.config.max_depth:
            return out
        for name, attr in body.attrs.items():
            path = f"{prefix}{name}"
            found: list[str] = []
            self.loader.sinks.append(found)
            try:
                if address is None:
                    value = self._argument(attr, bindings)
                elif address.startswith("locals#"):
                    value = self.local(name)
                else:
                    value = self._attribute(attr, address, bindings)
            finally:
                self.loader.sinks.pop()
            out[name] = self._sized(value, attr)
            if attr.file == place.file:  # an override file has other lines
                place.line_map[path] = attr.line
                _map_value_lines(attr.expr, path, place.line_map, 0, 0)
            exact = _exact_refs(value)
            place.refs.extend((path, target) for target in dict.fromkeys(found if exact is None else exact))
        for block in body.blocks:
            if block.type == "dynamic" and block.labels:
                self._expand_dynamic(block, prefix, bindings, out, place, depth)
                continue
            existing = out.setdefault(block.type, [])
            if not isinstance(existing, list):
                continue
            path = f"{prefix}{block.type}[{len(existing)}]"
            if block.file == place.file:
                place.line_map[path] = block.line
            existing.append(self._eval_body(block.body, f"{path}.", bindings, place, None, depth + 1))
        return out

    def _sized(self, value: Any, attr: Attr) -> Any:
        """The value, unless the attributes of the scan get so large that no rule could read them all."""
        self.loader.size += weigh(value)
        if self.loader.size <= MAX_SIZE:
            return value
        message = "the attributes of this scan are too large to work with; this one and later ones count as unknown"
        self.loader.gave_up(attr.file, attr.line, message)
        return Unknown(TOO_LARGE)

    def _expand_dynamic(
        self, block: Block, prefix: str, bindings: dict[str, Any], out: dict[str, Any], place: _Place, depth: int
    ) -> None:
        label = block.labels[0]
        content = next((b for b in block.body.blocks if b.type == "content"), None)
        if content is None:
            return
        iterator_attr = block.body.attrs.get("iterator")
        iterator = (static_name(iterator_attr.expr) if iterator_attr else None) or label
        for_each = block.body.attrs.get("for_each")
        collection: Any = Unknown("dynamic block has no for_each")
        found: list[str] = []
        if for_each is not None:
            self.loader.sinks.append(found)
            try:
                collection = self.evaluate(for_each, bindings)
            finally:
                self.loader.sinks.pop()
            place.refs.extend((f"{prefix}{label}", target) for target in dict.fromkeys(found))
        doubtful = 0  # so many items at the end may not be there
        if isinstance(collection, list | dict):
            items = entries(collection)
        else:
            doubtful = 1
            reason = collection.reason if is_unknown(collection) else "for_each is not a collection"
            unknown = Unknown(
                f"dynamic block iterates over an unknown collection ({reason})",
                ref=collection.ref if is_unknown(collection) else None,
            )
            items = [(unknown, unknown)]
        allowed = max(0, min(MAX_DYNAMIC_ITEMS, MAX_EXPANDED - self.loader.expanded))
        if len(items) > allowed:
            message = f"dynamic block '{label}' has {len(items)} items, only {allowed} were looked at one by one"
            self.loader.gave_up(block.file, block.line, message)
            unknown = Unknown("one of the items of a dynamic block that were not looked at")
            items = [*items[:allowed], (unknown, unknown)]
            doubtful = 1
        if not items:
            return  # no block at all, and that is known
        existing = out.setdefault(label, [])
        if not isinstance(existing, list):
            return
        self.loader.expanded += len(items)
        for position, (key, value) in enumerate(items, start=1):
            path = f"{prefix}{label}[{len(existing)}]"
            if content.file == place.file:
                place.line_map[path] = content.line
            scope = {**bindings, iterator: PerInstance({"key": key, "value": value}, [])}
            made = self._eval_body(content.body, f"{path}.", scope, place, None, depth + 1)
            existing.append(MaybeBlock(made) if position > len(items) - doubtful else made)

    # ---- child modules

    def _child(self, name: str) -> _Module | None:
        """The module behind a call; None when it is not scanned or has no instance."""
        if name not in self.children:
            self.children[name] = None  # the answer while its `count` is worked out
            self.children[name] = self._load_child(name, self.calls[name])
        return self.children[name]

    def _load_child(self, name: str, block: Block) -> _Module | None:
        source_attr = block.body.attrs.get("source")
        source = static_string(source_attr.expr) if source_attr else None
        shown = clean_line(_CREDENTIALS.sub("", source or ""), 160)
        if not source:
            problem = "has no literal source, not scanned"
        elif source.startswith(("/", "~")) or (len(source) > 2 and source[1] == ":" and source[0].isalpha()):
            problem = f"source {shown} is an absolute path outside the scan root, not scanned"
        elif not source.startswith(("./", "../")):
            problem = f"({shown}): not scanned (remote module)"
        else:
            child = self._load_local(name, block, self.loader.target_of(self.files.rel, source), shown)
            if not isinstance(child, str):
                return child
            problem = child
        self.loader.notice("not_scanned", block.file, block.line, f"module '{name}' {problem}")
        return None

    def _load_local(self, name: str, block: Block, target: str, shown: str) -> _Module | str | None:
        """The called module, None when the call has no instance, or the reason why it is not scanned."""
        loader = self.loader
        if target.startswith("..") or not is_within(loader.base / target, loader.base):
            return f"source {shown} resolves outside the scan root, not scanned"
        if matches_skip(target, loader.config.skip_paths):
            return f"source {shown} is skipped by configuration"
        if self._has_no_instance(block, f"module.{name}"):
            loader.mark_unused(target)
            return None
        if target in self.chain or len(self.chain) >= loader.config.max_module_depth:
            return "is nested too deeply or calls itself, not scanned"
        if loader.instances >= MAX_MODULE_INSTANCES:
            return "not scanned (module instance limit reached)"
        files = loader.module_files(target)
        if files is None or not files.has_code:
            return f"source {shown} has no Terraform files, not scanned"
        return _Module(
            loader,
            files,
            module_path=self.address(f"module.{name}"),
            root=self.root,
            caller=self,
            call=block,
            chain=(*self.chain, target),
        )

    # ---- resources

    def _provider_of(self, block: Block, type_name: str) -> str:
        """The provider configuration of a resource as the root module knows it: `aws`, `aws.west`."""
        attr = block.body.attrs.get("provider")
        name = static_reference(attr.expr) if attr is not None else None
        return clean_line(self._provider(name or type_name.removeprefix("data.").partition("_")[0]))

    def _provider(self, name: str) -> str:
        if self.caller is None or self.call is None:
            return name
        base, _, alias = name.partition(".")
        for block in self.files.of_type("provider"):
            attrs = block.body.attrs
            own = static_string(attrs["alias"].expr) if "alias" in attrs else ""
            if block.labels[:1] == [base] and own == alias and set(attrs) - {"alias", "version"}:
                return f"{self.module_path}:{name}"  # a configuration that the module has for itself
        given = self.call.body.attrs.get("providers")
        for element in unwrap_term(given.expr).children if given is not None else []:
            if isinstance(element, Tree) and element.data == "object_elem":
                key, value = element.children[0], meaningful_trees(element)[-1]
                if isinstance(key, Tree) and static_reference(meaningful_trees(key)[0]) == name:
                    return self.caller._provider(static_reference(value) or name)
        return self.caller._provider(name)

    def _make(self, block: Block, kind: str, type_name: str, name: str, address: str) -> Resource:
        place = _Place(block.file)
        body = block.body
        if kind == "variable":
            body = Body({k: v for k, v in body.attrs.items() if k != "type"}, [])
        attributes = self._eval_body(body, "", self._scope(block, address), place, address)
        return Resource(
            id=self.resource_id(address),
            address=clean_line(self.address(address)),
            kind=kind,
            type=clean_line(type_name),
            name=clean_line(name),
            attributes=attributes,
            location=Location(file=block.file, start_line=block.line, end_line=max(block.line, block.end_line)),
            source="terraform",
            module_path=self.module_path,
            root=self.root.rel,
            provider=self._provider_of(block, type_name) if kind in {"resource", "data"} else "",
            line_map=place.line_map,
            refs=place.refs,
        )

    def emit(self) -> list[Resource]:
        """All resources of this module instance and of the modules it calls."""
        out: list[Resource] = []
        counters: dict[str, int] = {}
        for block in self.files.blocks:
            labels = block.labels
            if block.type in {"resource", "data"} and len(labels) >= 2:
                type_name = labels[0] if block.type == "resource" else f"data.{labels[0]}"
                address = f"{type_name}.{labels[1]}"
                if not self._has_no_instance(block, address):
                    out.append(self._make(block, block.type, type_name, labels[1], address))
            elif block.type == "variable" and labels:
                out.append(self._make(block, "variable", "variable", labels[0], f"var.{labels[0]}"))
            elif block.type in {"output", "module"} and labels:
                out.append(self._make(block, block.type, block.type, labels[0], f"{block.type}.{labels[0]}"))
            elif block.type == "provider" and labels:
                alias = static_string(block.body.attrs["alias"].expr) if "alias" in block.body.attrs else None
                address = f"provider.{labels[0]}" + (f".{alias}" if alias else "")
                out.append(self._make(block, "provider", f"provider.{labels[0]}", alias or labels[0], address))
            elif block.type in {"locals", "terraform"}:
                counters[block.type] = counters.get(block.type, 0) + 1
                address = f"{block.type}#{counters[block.type]}"
                out.append(self._make(block, block.type, block.type, block.type, address))
        for name in self.calls:
            child = self._child(name)
            if child is not None:
                out.extend(child.emit())
        return out


def _without_index(accessors: list[Accessor]) -> list[Accessor]:
    """The steps from the first attribute name on: the instances of a block are all alike."""
    first = next((i for i, (kind, _) in enumerate(accessors) if kind == "attr"), len(accessors))
    return list(accessors[first:])


def _each(collection: Any) -> dict[str, Any]:
    """`each.key` and `each.value` for all instances at once."""
    source = identity(collection)
    is_set = kind_of(collection) == "set" or (source is not None and source.startswith("<toset("))
    if isinstance(collection, list | dict) and collection and not is_open(collection):
        pairs = entries(collection)[:MAX_INSTANCES]
        key = one_of([key for key, _ in pairs], "each.key differs between the instances")
        value = one_of([value for _, value in pairs], "each.value differs between the instances")
    else:
        key = Unknown("each.key is only known per instance")
        if isinstance(collection, Unknown) and collection.partial is None:
            value = collection
        else:
            value = Unknown("each.value is only known per instance", seen=(collection,))
    found = {"key": key, "value": value}
    for name, one in found.items():
        if isinstance(one, Unknown):  # in a set the key and the value are the same
            origin = source and f"each.{'key' if is_set else name} of {source}"
            found[name] = one.but(every=True, origin=origin)
    return found


def _of_one_instance(value: Any) -> Any:
    """What is read from one of several instances. A value that stands for all of them says less there."""
    return value.but(every=False, origin=None) if isinstance(value, Unknown) and value.every else value


def _exact_refs(value: Any) -> list[str] | None:
    """The resources a value consists of, when every part of it says which one it belongs to.

    `local.buckets.logs` is then a reference to one bucket, not to all that `local.buckets` names.
    """
    refs: dict[str, None] = {}
    pending = [value]
    while pending and len(refs) < 100:
        current = pending.pop()
        if isinstance(current, Unknown) and current.options is not None:
            pending.extend(current.options)
        elif isinstance(current, Unknown) and current.ref is not None:
            refs[current.ref] = None
        elif isinstance(current, list) and current:
            pending.extend(current)
        else:
            return None
    return sorted(refs) if refs and not pending else None


def _map_value_lines(node: Tree, path: str, line_map: dict[str, int], offset: int, depth: int) -> None:
    """Record the line of every key and element inside a literal object/tuple value."""
    if depth > MAX_LINE_MAP_DEPTH:
        return
    inner = unwrap_term(node)
    kind = str(inner.data)
    if kind == "object":
        for element in inner.children:
            if not (isinstance(element, Tree) and element.data == "object_elem"):
                continue
            key_node = element.children[0]
            key = static_key(key_node) if isinstance(key_node, Tree) else str(key_node)
            if key is None:
                continue
            child_path = join_path(path, key)
            line_map[child_path] = line_of(element) + offset
            _map_value_lines(meaningful_trees(element)[-1], child_path, line_map, offset, depth + 1)
    elif kind == "tuple":
        for index, item in enumerate(meaningful_trees(inner)):
            child_path = f"{path}[{index}]"
            line_map[child_path] = line_of(item) + offset
            _map_value_lines(item, child_path, line_map, offset, depth + 1)
    elif kind == "function_call":
        names = [str(c.children[0]) for c in inner.children if isinstance(c, Tree) and c.data == "identifier"]
        arguments = next((c for c in inner.children if isinstance(c, Tree) and c.data == "arguments"), None)
        if len(names) == 1 and names[0] in _PASS_THROUGH_FUNCTIONS and arguments is not None:
            args = meaningful_trees(arguments)
            if args:
                _map_value_lines(args[0], path, line_map, offset, depth + 1)
    elif kind in {"heredoc_template", "heredoc_template_trim"} and offset == 0:
        token = inner.children[0]
        text = heredoc_body(str(token)) if isinstance(token, Token) else ""
        body = text.strip()
        if body[:1] in {"{", "["} and len(body) < 200_000:
            parsed = parse_expression(body)
            if parsed is not None:
                skipped = text[: len(text) - len(text.lstrip())].count("\n")
                _map_value_lines(parsed, path, line_map, line_of(inner) + skipped, depth + 1)


# --------------------------------------------------------------------------- files with values


def _values_file(loader: Loader, files: ModuleFiles, rel: str) -> Resource:
    """A `.tfvars` file as a resource of its own: the values stand there, whoever uses them."""
    written = files.tfvars[rel]
    empty = ModuleFiles(files.rel, files.directory)  # only constants may stand in such a file
    module = _Module(loader, empty, module_path="", root=files, caller=None, call=None, chain=(files.rel,))
    place = _Place(rel)
    attributes = module._eval_body(written.body, "", {}, place) if written.body is not None else dict(written.values)
    lines = (written.text or "").rstrip("\n").split("\n")
    if written.body is None:
        for number, line in enumerate(lines, start=1):
            key = _JSON_KEY.match(line)
            if key is not None and key.group(1) in attributes:
                place.line_map.setdefault(join_path("", key.group(1)), number)
    name = posixpath.basename(rel)
    return Resource(
        id=module.resource_id(name),
        address=clean_line(name),
        kind="tfvars",
        type="tfvars",
        name=clean_line(name),
        attributes=attributes,
        location=Location(file=rel, start_line=1, end_line=len(lines)),
        source="terraform",
        root=files.rel,
        line_map=place.line_map,
    )


# --------------------------------------------------------------------------- entry point


def parse_terraform(
    base: Path,
    files: list[DiscoveredFile],
    config: Config,
    parsed: Mapping[str, object] | None = None,
    variables: Mapping[str, Any] | None = None,
) -> tuple[list[Resource], list[Notice], dict[str, str]]:
    """Parse every Terraform directory under `base`. Returns resources, notices and file texts.

    `parsed` maps relative paths to `TerraformFile` results made ahead (by worker processes); a
    file that is not in it is read and parsed here by the same function. `variables` are values for
    the variables of the module in `base` itself, as a plan gives them; they win over tfvars files.
    """
    discovered: dict[str, list[DiscoveredFile]] = {}
    for item in files:
        discovered.setdefault(posixpath.dirname(item.rel) or ".", []).append(item)
    loader = Loader(base, config, discovered, parsed, variables)
    resources: list[Resource] = []

    def scan_root(directory: str) -> None:
        module_files = loader.module_files(directory)
        if module_files is None or not module_files.has_code:
            return
        loader.sinks.clear()
        try:
            root = _Module(
                loader, module_files, module_path="", root=module_files, caller=None, call=None, chain=(directory,)
            )
            resources.extend(root.emit())
        except RecursionError:
            loader.notice("parse_error", directory, None, "Terraform module is nested too deeply to evaluate")

    directories = sorted(discovered)
    called: set[str] = set()
    for directory in directories:
        called |= loader.local_module_targets(directory)
    for directory in directories:
        # A module that others call is evaluated with their inputs, unless it has values of its own.
        module_files = loader.module_files(directory)
        if directory not in called or (module_files is not None and module_files.values):
            scan_root(directory)
    for directory in directories:
        if directory not in loader.visited:  # directories that call each other, or a call that was not followed
            scan_root(directory)
    for directory in directories:
        module_files = loader.module_files(directory)
        if module_files is not None:
            loader.sinks.clear()
            resources.extend(_values_file(loader, module_files, rel) for rel in module_files.tfvars)
    return resources, loader.notices, loader.sources

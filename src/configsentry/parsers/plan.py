"""Terraform plans in JSON (`terraform show -json <plan file>`) -> resources.

A plan knows what the source leaves open: variables, data sources, `count` and `for_each`, remote
modules. It does not know lines, and a value that exists only after the apply is missing from it.
`read_plan` turns a plan into resources of its own; `merge_with_source` puts them in the place of
the resources parsed from the Terraform files the plan was made from.

A plan lists every attribute of a resource, whether somebody set it or not. The rules ask what
somebody set, so an attribute that is unknown until the apply counts as absent unless the
configuration part of the plan mentions it, and null, an empty list and an empty text are absent.

Nothing here runs Terraform, and nothing in the file is trusted to have the documented shape.
"""

from __future__ import annotations

import codecs
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from configsentry.config import ConfigError
from configsentry.models import Location, Notice, Resource, Unknown, join_path
from configsentry.parsers.plan_blocks import Merge, Places, partners
from configsentry.parsers.tf_values import ANY_VALUE
from configsentry.sanitize import clean_line

__all__ = ["MAX_PLAN_BYTES", "Plan", "PlanError", "base_address", "looks_like_plan", "merge_with_source", "read_plan"]

MAX_PLAN_BYTES = 50 * 1024 * 1024
MAX_DEPTH = 100
MAX_SHOWN = 5  # addresses named in one notice
MAX_LINKS = 200_000  # references between instances; one that names every instance multiplies them
AFTER_APPLY = "known only after apply"

_KEY = re.compile(r'\[(?:"(?:[^"\\]|\\.)*"|\d+)\]')
_MODULE_STEP = re.compile(r"\.?module\.[^.\[]+(?:" + _KEY.pattern + ")?")
_STEPS = re.compile(r"[.\[\]\"]+")  # between the names of a reference
_ADDRESS = re.compile(r'"address"\s*:\s*("(?:[^"\\]|\\.)*")')
_BOMS = ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))
_HOW = "make it with: terraform show -json <plan file> > plan.json"
_KNOWN_FORMAT = 1  # the major version of `format_version` this reader was written for
# Names in a reference that never carry a value of their own: the collection they come from is named too.
_NOT_VALUES = ("each.", "count.", "path.", "terraform.", "self.")

# Attributes that the provider fills with what other resources set, once the object exists. When
# one of those resources is in the plan, the copy would be reported a second time.
_INGRESS = ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule")
_COPIES: dict[str, dict[str, tuple[str, ...]]] = {
    "aws_security_group": {"ingress": _INGRESS},
    "aws_default_security_group": {"ingress": _INGRESS},
    "aws_route_table": {"route": ("aws_route",)},
    "aws_iam_role": {
        "inline_policy": ("aws_iam_role_policy",),
        "managed_policy_arns": ("aws_iam_role_policy_attachment", "aws_iam_policy_attachment"),
    },
    "aws_opensearch_domain": {"access_policies": ("aws_opensearch_domain_policy",)},
    "aws_elasticsearch_domain": {"access_policies": ("aws_elasticsearch_domain_policy",)},
    "aws_s3_bucket": {
        "acl": ("aws_s3_bucket_acl",),
        "grant": ("aws_s3_bucket_acl",),
        "logging": ("aws_s3_bucket_logging",),
        "policy": ("aws_s3_bucket_policy",),
        "server_side_encryption_configuration": ("aws_s3_bucket_server_side_encryption_configuration",),
        "versioning": ("aws_s3_bucket_versioning",),
    },
}


class PlanError(ConfigError):
    """The plan cannot be used (exit code 2): a gate must not pass because its input is broken."""


@dataclass
class Plan:
    """What a plan says, ready for the rules."""

    name: str
    resources: list[Resource] = field(default_factory=list)
    declarations: list[Resource] = field(default_factory=list)  # variables and providers
    notices: list[Notice] = field(default_factory=list)
    variables: dict[str, Any] = field(default_factory=dict)  # values of the root module in use
    supplied: set[str] = field(default_factory=set)  # texts that came from outside the configuration
    sensitive: set[str] = field(default_factory=set)  # texts that Terraform marks as sensitive
    undecided: dict[str, set[str]] = field(default_factory=dict)  # unknown, and the configuration is silent
    copied: dict[str, set[str]] = field(default_factory=dict)  # left out: what the provider repeats
    repeated: set[str] = field(default_factory=set)  # configured with count or for_each, by base address


# --------------------------------------------------------------------------- addresses


def base_address(address: str) -> str:
    """An address without instance keys: `module.a["x"].aws_y.z[0]` -> `module.a.aws_y.z`."""
    return _KEY.sub("", address)


def _module_steps(address: str) -> list[str]:
    """`module.a["x"].module.b.aws_y.z` -> `['module.a["x"]', 'module.a["x"].module.b']`."""
    steps: list[str] = []
    position = 0
    while len(steps) < MAX_DEPTH and (match := _MODULE_STEP.match(address, position)):
        position = match.end()
        steps.append(address[:position])
    return steps


def _same_modules(address: str, other: str) -> bool:
    """Whether two addresses agree on the keys of the modules they have in common."""
    keys = {base_address(step): step for step in _module_steps(address)}
    return all(keys.get(base_address(step), step) == step for step in _module_steps(other))


class _Instances:
    """The planned instances of every resource, and which of them one instance refers to."""

    def __init__(self) -> None:
        self.of: dict[str, list[str]] = {}  # base address -> instance addresses
        self.links = 0
        self._near: dict[tuple[str, str], tuple[list[str], dict[str, list[str]]]] = {}

    def add(self, address: str) -> None:
        self.of.setdefault(base_address(address), []).append(address)

    def nearest(self, address: str, base: str, *, keyed: bool, key: str = "") -> list[str]:
        """Instances of `base` that `address` refers to: those of its own module instance, and of them
        the one with the written `key`, or (`keyed`: through `each` or `count`) the same key."""
        steps = _module_steps(address)
        module = steps[-1] if steps else ""
        if (module, base) not in self._near:
            members = self.of.get(base, [])
            near = [m for m in members if _same_modules(address, m)] or members
            by_key: dict[str, list[str]] = {}
            for member in near:
                for found in _KEY.findall(member):
                    by_key.setdefault(found, []).append(member)
            self._near[module, base] = near, by_key
        near, by_key = self._near[module, base]
        if key:
            chosen = [m for m in by_key.get(key, []) if m.endswith(key)]
        elif keyed:
            chosen = list(dict.fromkeys(m for own in _KEY.findall(address) for m in by_key.get(own, []))) or near
        else:
            chosen = near
        self.links += len(chosen)
        return chosen if self.links <= MAX_LINKS else chosen[:1]


# --------------------------------------------------------------------------- small readers


def looks_like_plan(text: str) -> bool:
    """Whether a JSON text is a plan or a state as `terraform show -json` writes them."""
    return '"format_version"' in text and '"terraform_version"' in text


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _texts(value: Any, depth: int = 0) -> Iterator[str]:
    """Every text in a value, without outer blanks."""
    if isinstance(value, str):
        if value.strip():
            yield value.strip()
    elif depth < MAX_DEPTH and isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _texts(item, depth + 1)


def _marked(value: Any, marks: Any, depth: int = 0) -> Iterator[str]:
    """The texts of a value that are marked with true in a tree of the same shape."""
    if marks is True:
        yield from _texts(value)
    elif depth < MAX_DEPTH and isinstance(value, dict) and isinstance(marks, dict):
        for key, mark in marks.items():
            yield from _marked(value.get(key), mark, depth + 1)
    elif depth < MAX_DEPTH and isinstance(value, list) and isinstance(marks, list):
        for item, mark in zip(value, marks, strict=False):
            yield from _marked(item, mark, depth + 1)


def _load(path: Path, name: str) -> tuple[dict[str, Any], str]:
    try:
        if path.stat().st_size > MAX_PLAN_BYTES:
            raise PlanError(f"{name}: the plan is larger than {MAX_PLAN_BYTES // (1024 * 1024)} MB")
        data = path.read_bytes()
    except OSError as exc:
        raise PlanError(f"{name}: cannot read the plan: {exc.strerror or type(exc).__name__}") from exc
    if data.startswith(b"PK"):
        raise PlanError(f"{name} is a plan in Terraform's own format, not JSON; {_HOW}")
    encoding = next((codec for bom, codec in _BOMS if data.startswith(bom)), "utf-8")
    text = data.decode(encoding, errors="replace").replace("\r\n", "\n")
    try:
        document = json.loads(text)
    except RecursionError:
        raise PlanError(f"{name}: the plan is nested too deeply") from None
    except ValueError:
        if text.lstrip().startswith('{"@level"'):
            raise PlanError(f"{name} is the log of a Terraform run, not a plan; {_HOW}") from None
        raise PlanError(f"{name} is not valid JSON; {_HOW}") from None
    if not isinstance(document, dict) or not isinstance(document.get("resource_changes", []), list):
        raise PlanError(f"{name} is not a Terraform plan; {_HOW}")
    if "resource_changes" not in document and "planned_values" not in document:
        if "terraform_version" in document and "values" in document:
            raise PlanError(f"{name} is a Terraform state, not a plan; {_HOW}")
        raise PlanError(f"{name} is not a Terraform plan; {_HOW}")
    if "resource_changes" not in document and _plans_resources(_dict(document.get("planned_values"))):
        raise PlanError(f"{name} lists planned values but no resource changes, which is what is read; {_HOW}")
    return document, text


def _plans_resources(values: dict[str, Any]) -> bool:
    waiting = [_dict(values.get("root_module"))]
    for module in waiting[: MAX_DEPTH * 100]:  # the list grows while it is walked
        if _list(module.get("resources")):
            return True
        waiting.extend(map(_dict, _list(module.get("child_modules"))))
    return False


def read_plan(path: Path, name: str | None = None) -> Plan:
    """Read a plan. Raises `PlanError` when the file is not one. `name` is shown in findings."""
    shown = clean_line(name or path.name, 300)
    document, text = _load(path, shown)
    try:
        return _Reader(document, text, shown).read()
    except RecursionError:
        raise PlanError(f"{shown}: the plan is nested too deeply") from None


# --------------------------------------------------------------------------- the configuration part


def _is_repeated(entry: dict[str, Any]) -> bool:
    return "count_expression" in entry or "for_each_expression" in entry


def _is_leaf(expression: Any) -> bool:
    """Whether an expression stands for a value (and is not a nested block with expressions)."""
    return isinstance(expression, dict) and expression.keys() <= {"constant_value", "references"}


def _references(expression: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, list[Any]]]:
    """`(attribute path, references)` for every value of an expression tree that has references."""
    if depth > MAX_DEPTH:
        return
    if _is_leaf(expression):
        names = _list(expression.get("references"))
        if names:
            yield path, names
    elif isinstance(expression, dict):
        for key, item in expression.items():
            yield from _references(item, join_path(path, str(key)), depth + 1)
    elif isinstance(expression, list):
        for index, item in enumerate(expression):
            yield from _references(item, f"{path}[{index}]", depth + 1)


def _view(expression: Any, depth: int = 0) -> Any:
    """What the configuration says about a value: a constant, or something that is not known here."""
    if depth > MAX_DEPTH:
        return Unknown("nested too deeply")
    if _is_leaf(expression):
        return expression["constant_value"] if "constant_value" in expression else Unknown("a reference")
    if isinstance(expression, dict):
        return {key: _view(item, depth + 1) for key, item in expression.items()}
    if isinstance(expression, list):
        return [_view(item, depth + 1) for item in expression]
    return Unknown("not in the configuration")


def _seen(value: Any, marks: Any, depth: int = 0) -> Any:
    """A planned value with what is known only after the apply as unknown."""
    if marks is True or depth > MAX_DEPTH:
        return Unknown(AFTER_APPLY)
    if isinstance(value, dict) or isinstance(marks, dict):
        known, open_ = _dict(value), _dict(marks)
        return {key: _seen(known.get(key), open_.get(key), depth + 1) for key in dict.fromkeys([*known, *open_])}
    if isinstance(value, list):
        open_list = _list(marks)
        return [_seen(item, open_list[i] if i < len(open_list) else None, depth + 1) for i, item in enumerate(value)]
    return value


def _constants(value: Any, depth: int = 0) -> Iterator[str]:
    """The texts that are written in the configuration itself."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _texts(item) if key in {"constant_value", "default"} else _constants(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _constants(item, depth + 1)


@dataclass
class _Module:
    """One module of the configuration (not of the instances: `count` does not multiply it)."""

    address: str
    body: dict[str, Any]
    parent: _Module | None = None
    inputs: dict[str, Any] = field(default_factory=dict)
    repeated: bool = False
    children: dict[str, _Module] = field(default_factory=dict)

    @property
    def prefix(self) -> str:
        return f"{self.address}." if self.address else ""


class _Target(NamedTuple):
    """What a reference leads to: a resource, the key written with it, whether `each`/`count` is used."""

    base: str
    key: str
    keyed: bool


class _Configuration:
    """The expressions of a plan: what is set, to which constant, and what it refers to."""

    def __init__(self, root: dict[str, Any]) -> None:
        self.root = _Module("", root)
        self.modules: list[_Module] = []
        self.resources: dict[str, dict[str, Any]] = {}  # by base address
        self.owner: dict[str, _Module] = {}
        self.repeated: set[str] = set()
        self._cache: dict[tuple[str, str], list[_Target]] = {}
        self._add(self.root, 0)

    def _add(self, module: _Module, depth: int) -> None:
        self.modules.append(module)
        for entry in map(_dict, _list(module.body.get("resources"))):
            address = _text(entry.get("address"))
            if address:
                base = module.prefix + base_address(address)
                self.resources[base] = entry
                self.owner[base] = module
                if module.repeated or _is_repeated(entry):
                    self.repeated.add(base)
        if depth >= MAX_DEPTH:
            return
        for name, raw in _dict(module.body.get("module_calls")).items():
            call = _dict(raw)
            child = _Module(
                address=f"{module.prefix}module.{name}",
                body=_dict(call.get("module")),
                parent=module,
                inputs=_dict(call.get("expressions")),
                repeated=module.repeated or _is_repeated(call),
            )
            module.children[name] = child
            self._add(child, depth + 1)

    def targets(self, module: _Module, names: Any) -> list[_Target]:
        """The resources that a list of references leads to, through variables and outputs."""
        texts = [name for name in _list(names) if isinstance(name, str)]
        keyed = any(name.startswith(("each.", "count.")) for name in texts)
        found: dict[tuple[str, str], _Target] = {}
        for name in texts:
            for target in self._follow(module, name):
                found.setdefault(target[:2], target._replace(keyed=target.keyed or keyed))
        # `aws_x.y[0].id` is listed together with `aws_x.y`: the more exact one counts.
        exact = {base for base, key in found if key}
        return [target for target in found.values() if target.key or target.base not in exact]

    def _follow(self, module: _Module, name: str) -> list[_Target]:
        known = (module.address, name)
        if known not in self._cache:
            self._cache[known] = []  # a cycle leads nowhere
            self._cache[known] = self._resolve(module, name)
        return self._cache[known]

    def _resolve(self, module: _Module, name: str) -> list[_Target]:
        # Dots inside instance keys do not separate names.
        parts = _KEY.sub(lambda key: key.group().replace(".", "\0"), name).split(".")
        plain = [_KEY.sub("", part) for part in parts]
        if len(parts) < 2:
            return []
        if plain[0] == "var":
            return self._behind(module.parent, module.inputs.get(plain[1])) if module.parent is not None else []
        if plain[0] == "module":
            child = module.children.get(plain[1])
            if child is None:
                return []
            outputs = _dict(child.body.get("outputs"))
            if len(parts) > 2:
                return self._behind(child, _dict(outputs.get(plain[2])).get("expression"))
            # `module.x[each.key].id` is listed as `module.x`. Without the output's name only a module
            # that leads to a single resource says which one is meant.
            every = [t for output in outputs.values() for t in self._behind(child, _dict(output).get("expression"))]
            return every if len({target.base for target in every}) == 1 else []
        length = 3 if plain[0] == "data" else 2
        base = module.prefix + ".".join(plain[:length])
        if base not in self.resources:
            return []
        key = _KEY.search(parts[min(length, len(parts)) - 1])
        return [_Target(base, key.group().replace("\0", ".") if key else "", False)]

    def _behind(self, module: _Module | None, expression: Any) -> list[_Target]:
        if module is None:
            return []
        return [target for _, names in _references(expression) for target in self.targets(module, names)]


# --------------------------------------------------------------------------- the reader

_SILENT = object()  # the configuration is known and does not mention the attribute


def _is_planned(change: dict[str, Any]) -> bool:
    """Whether an entry of `resource_changes` is an object that exists after the apply."""
    return (
        bool(_text(change.get("address")))
        and bool(_text(change.get("type")))
        and not change.get("deposed")
        and isinstance(_dict(change.get("change")).get("after"), dict)
    )


def _address_lines(text: str) -> dict[str, int]:
    """The line of each address among the resource changes. A plan on one line gives line 1."""
    position = max(0, text.find('"resource_changes"'))
    line = text.count("\n", 0, position) + 1
    lines: dict[str, int] = {}
    for match in _ADDRESS.finditer(text, position):
        line += text.count("\n", position, match.start())
        position = match.start()
        try:
            lines.setdefault(json.loads(match.group(1)), line)
        except ValueError:
            continue
    return lines


class _Reader:
    def __init__(self, document: dict[str, Any], text: str, name: str) -> None:
        self.document = document
        self.configuration = _dict(document.get("configuration"))
        self.config = _Configuration(_dict(self.configuration.get("root_module")))
        self.plan = Plan(name, repeated=self.config.repeated)
        self.lines = _address_lines(text)
        self.instances = _Instances()
        self.places = Places()  # expression paths -> planned paths, of the resource being read
        self.created: set[str] = set()  # addresses of objects that do not exist before the apply

    def read(self) -> Plan:
        changes: dict[str, dict[str, Any]] = {}
        planned = map(_dict, _list(self.document.get("resource_changes")))
        for change in (*planned, *self._already_read()):
            if _is_planned(change) and change["address"] not in changes:
                changes[change["address"]] = change
                self.instances.add(change["address"])
        self._declarations()
        passed_in = set(self.plan.supplied)
        self.plan.resources = [self._resource(address, change) for address, change in changes.items()]
        self._drop_copies()
        version = _text(self.document.get("format_version"))
        major = version.partition(".")[0]
        if major.isdigit() and int(major) > _KNOWN_FORMAT:
            shown = clean_line(version, 20)
            self._warn(f"the plan has format_version {shown}; this reader knows version 1, so parts may be missing")
        if not self.configuration:  # only the variables are known to come from outside
            self.plan.supplied = passed_in
        self.plan.supplied -= set(_constants(self.configuration))
        if self.instances.links > MAX_LINKS:
            self._warn(f"more than {MAX_LINKS:,} references between instances; the rest lead to one instance each")
        if self.document.get("errored") is True:
            self._warn("the plan ended with errors, so resources can be missing from it")
        elif self.document.get("complete") is False:
            self._warn("the plan is not complete: part of the configuration was deferred or not targeted")
        return self.plan

    def _already_read(self) -> Iterator[dict[str, Any]]:
        """Data sources that Terraform read while it made the plan: they are in the prior state."""
        values = _dict(_dict(self.document.get("prior_state")).get("values"))
        waiting = [_dict(values.get("root_module"))]
        for module in waiting:  # the list grows while it is walked
            waiting.extend(map(_dict, _list(module.get("child_modules"))))
            for entry in map(_dict, _list(module.get("resources"))):
                if entry.get("mode") == "data" and isinstance(entry.get("values"), dict):
                    seen = {"after": entry["values"], "after_sensitive": entry.get("sensitive_values")}
                    yield {**{k: entry.get(k) for k in ("address", "mode", "type", "name")}, "change": seen}

    def _warn(self, message: str) -> None:
        self.plan.notices.append(Notice(kind="warning", file=self.plan.name, message=message))

    def _make(self, address: str, kind: str, type_name: str, name: str, attributes: dict[str, Any]) -> Resource:
        line = self.lines.get(address, 1)
        shown = clean_line(address, 500)
        steps = _module_steps(address)
        return Resource(
            id=shown,
            address=shown,
            kind=kind,
            type=clean_line(type_name, 200),
            name=clean_line(name, 200),
            attributes=attributes,
            location=Location(file=self.plan.name, start_line=line, end_line=line),
            source="terraform",
            module_path=clean_line(steps[-1], 500) if steps else "",
        )

    def _declarations(self) -> None:
        """Variables with their defaults, and providers: places where secrets are written down."""
        plan = self.plan
        declared = _dict(self.config.root.body.get("variables"))
        for name, entry in _dict(self.document.get("variables")).items():
            if "value" not in _dict(entry):
                continue
            plan.variables[name] = entry["value"]
            plan.supplied.update(_texts(entry["value"]))
            if _dict(declared.get(name)).get("sensitive") is True:
                plan.sensitive.update(_texts(entry["value"]))
        for module in self.config.modules:
            for name, entry in _dict(module.body.get("variables")).items():
                default = _dict(entry).get("default")
                if default is not None:
                    address = f"{module.prefix}var.{name}"
                    plan.declarations.append(self._make(address, "variable", "variable", name, {"default": default}))
        for key, raw in _dict(self.configuration.get("provider_config")).items():
            entry = _dict(raw)
            values = self._from_expression(self.config.root, _dict(entry.get("expressions")), "")
            if isinstance(values, dict) and values:
                name = _text(entry.get("name")) or key
                address = f"provider.{key}".replace(":", ".")
                alias = _text(entry.get("alias")) or name
                plan.declarations.append(self._make(address, "provider", f"provider.{name}", alias, values))

    # ---- one planned object

    def _resource(self, address: str, change: dict[str, Any]) -> Resource:
        base = base_address(address)
        detail = _dict(change.get("change"))
        configured = self.config.resources.get(base)
        expressions = _dict(configured.get("expressions")) if configured is not None else None
        module = self.config.owner.get(base, self.config.root)
        after, unknown = _dict(detail.get("after")), _dict(detail.get("after_unknown"))
        if "create" in _list(detail.get("actions")):
            self.created.add(clean_line(address, 500))
        self.places = Places()
        attributes = self._object(module, address, after, unknown, expressions, 0)
        if expressions is not None:
            silent = {name for name, mark in unknown.items() if mark is True and name not in expressions}
            if silent:
                self.plan.undecided[clean_line(address, 500)] = silent
        self.plan.sensitive.update(_marked(after, detail.get("after_sensitive")))
        data = change.get("mode") == "data"
        type_name = f"data.{change['type']}" if data else change["type"]
        resource = self._make(address, "data" if data else "resource", type_name, _text(change.get("name")), attributes)
        for path, names in _references(expressions):
            targets = self._linked(module, address, names)
            resource.refs.extend((place, target) for place in self.places.of(path) for target in targets)
        return resource

    def _linked(self, module: _Module, address: str, names: Any) -> list[str]:
        """The planned instances behind some references, seen from one instance."""
        found: list[str] = []
        for base, key, keyed in self.config.targets(module, names):
            found.extend(self.instances.nearest(address, base, keyed=keyed, key=key))
        return [clean_line(member, 500) for member in dict.fromkeys(found)]

    def _unknown(self, module: _Module, address: str, expression: Any, *, around: bool = False) -> Unknown:
        """An unknown value of an expression. `around`: the expression is that of a whole list of
        blocks, so the value can be any of the things it names; it is one of them only when it names one."""
        names = _list(expression.get("references")) if _is_leaf(expression) else []
        targets = self._linked(module, address, names)
        texts = [name for name in names if isinstance(name, str) and name]
        any_value = any(
            not ANY_VALUE.isdisjoint(_STEPS.split(text)[3 if text.startswith("data.") else 2 :]) for text in texts
        )
        if around:
            unclear = [
                text for text in texts if not text.startswith(_NOT_VALUES) and not self.config.targets(module, [text])
            ]
            any_value = any_value or bool(unclear) or len(targets) != 1
        return Unknown(
            f"{clean_line(texts[0], 200) if texts else 'the value'} is {AFTER_APPLY}",
            ref=targets[0] if targets and not any_value else None,
        )

    def _object(
        self,
        module: _Module,
        address: str,
        after: dict[str, Any],
        unknown: Any,
        expressions: Any,
        depth: int,
        path: str = "",
        around: Any = None,
    ) -> dict[str, Any]:
        """The attributes that are set, with their planned values.

        `expressions` is None where the configuration says nothing about the whole object (a block
        made with `dynamic`): then an unknown attribute may well be somebody's setting and stays.
        `around` is the expression of the whole list of blocks this object is one of.
        """
        result: dict[str, Any] = {}
        marks = _dict(unknown)
        for name in dict.fromkeys([*after, *marks]):
            expression = None if expressions is None else _dict(expressions).get(name, _SILENT)
            if marks.get(name) is True and expression is _SILENT:
                continue  # the provider decides it
            place = join_path(path, name)
            value = self._value(module, address, after.get(name), marks.get(name), expression, depth + 1, place, around)
            if value is not None and value != [] and value != "":
                result[name] = value
        return result

    def _value(
        self,
        module: _Module,
        address: str,
        after: Any,
        unknown: Any,
        expression: Any,
        depth: int,
        path: str = "",
        around: Any = None,
    ) -> Any:
        if depth > MAX_DEPTH:
            return Unknown("nested too deeply")
        nested = isinstance(expression, list | dict) and not _is_leaf(expression)
        if unknown is True:
            if expression is None and around is not None:
                return self._unknown(module, address, around, around=True)
            return self._from_expression(module, expression, address)
        if not nested and not (_is_leaf(expression) and "constant_value" in expression):
            self.plan.supplied.update(_texts(after))
        if _is_leaf(expression) and _list(expression.get("references")):
            around = expression
        if isinstance(after, dict):
            return self._object(module, address, after, unknown, expression if nested else None, depth, path, around)
        if isinstance(after, list):
            marks = _list(unknown)
            blocks: list[Any] = [None if nested else expression] * len(after)
            if isinstance(expression, list):  # blocks: Terraform keeps many in sets, in an order of its own
                seen = [_seen(item, marks[i] if i < len(marks) else None) for i, item in enumerate(after)]
                found = partners(seen, [_view(block) for block in expression])
                blocks = [expression[partner.place] if partner.place is not None else None for partner in found]
                for index, partner in enumerate(found):
                    if partner.place is not None:
                        self.places.note(f"{path}[{partner.place}]", f"{path}[{index}]")
                paired = {partner.place for partner in found}
                for index in range(len(expression)):
                    if index not in paired:
                        self.places.note(f"{path}[{index}]", None)
            return [
                self._value(
                    module,
                    address,
                    item,
                    marks[i] if i < len(marks) else None,
                    blocks[i],
                    depth + 1,
                    f"{path}[{i}]",
                    around,
                )
                for i, item in enumerate(after)
            ]
        return after

    def _from_expression(self, module: _Module, expression: Any, address: str, depth: int = 0) -> Any:
        """A value as far as the configuration alone tells it."""
        if depth > MAX_DEPTH:
            return Unknown("nested too deeply")
        if isinstance(expression, list):
            return [self._from_expression(module, item, address, depth + 1) for item in expression]
        if _is_leaf(expression):
            if "constant_value" in expression:
                return expression["constant_value"]
            return self._unknown(module, address, expression)
        if isinstance(expression, dict):
            return {k: self._from_expression(module, v, address, depth + 1) for k, v in expression.items()}
        return Unknown(AFTER_APPLY)

    def _drop_copies(self) -> None:
        """Take away what the provider only repeats from other resources of the plan.

        Only an object that exists holds such copies: the provider reads them back after an apply.
        A `dynamic` block is not in the configuration part either; the files can tell it apart.
        """
        referring: dict[str, set[str]] = {}
        for resource in self.plan.resources:
            for _, target in resource.refs:
                referring.setdefault(target, set()).add(resource.type)
        for resource in self.plan.resources:
            if resource.id in self.created:
                continue
            configured = _dict(_dict(self.config.resources.get(base_address(resource.address))).get("expressions"))
            for name, companions in _COPIES.get(resource.type, {}).items():
                copy = name not in configured and referring.get(resource.id, set()) & set(companions)
                if copy and resource.attributes.pop(name, None) is not None:
                    self.plan.copied.setdefault(resource.id, set()).add(name)


# --------------------------------------------------------------------------- together with the source


def merge_with_source(plan: Plan, source: Iterable[Resource]) -> tuple[list[Resource], set[str], list[Notice]]:
    """Put the planned resources in the place of those parsed from the scanned folder's own module.

    File, line, comments and references come from the source; values come from the plan, and from
    the source where the plan leaves them open. Returns the resources, the module calls that the
    plan has resources for (`module.x`), and notices about what does not fit together.
    """
    everything = list(source)
    own = {r.address: r for r in everything if r.root == "." and r.source == "terraform"}
    instances = _Instances()
    for resource in plan.resources:
        instances.add(resource.id)

    result: list[Resource] = []
    outdated: list[str] = []
    for resource in everything:
        if resource.kind in {"resource", "data"} and own.get(resource.address) is resource:
            if resource.address in instances.of or resource.address in plan.repeated:
                continue  # planned, or planned zero times
            if resource.kind == "resource":  # a plan may leave out a data source that nothing needs
                outdated.append(resource.address)
        result.append(resource)

    called: set[str] = set()
    strangers: list[str] = []
    for resource in plan.resources:
        written = own.get(base_address(resource.address))
        calls = [base_address(step) for step in _module_steps(resource.address)]
        called.update(calls)
        place = written or next((own[call] for call in reversed(calls) if call in own), None)
        if place is None:
            strangers.append(resource.address)
            result.append(resource)
            continue
        updated: dict[str, Any] = {"location": place.location}
        if written is not None:
            updated |= _together(resource, written, plan)
        result.append(resource.model_copy(update=updated))
    return [_relink(r, instances) if r.root == "." else r for r in result], called, _misfit(plan, outdated, strangers)


def _together(resource: Resource, written: Resource, plan: Plan) -> dict[str, Any]:
    """The planned values, with what the source knows where the plan does not, in the order of the
    files, with the lines and references of both moved to where their blocks now stand."""
    merge = Merge()
    # The plan could not decide these (`dynamic` blocks), or left them out as copies: the files decide.
    from_files = {*plan.undecided.get(resource.id, ()), *plan.copied.get(resource.id, ())} & written.attributes.keys()
    attributes = {
        name: merge.value(value, written.attributes.get(name), name)
        for name, value in resource.attributes.items()
        if name not in from_files
    }
    attributes |= {name: written.attributes[name] for name in sorted(from_files)}
    lines: dict[str, int] = {}
    for path, line in written.line_map.items():
        for place in merge.written.of(path):
            lines.setdefault(place, line)
    refs = [(place, target) for path, target in resource.refs for place in merge.planned.of(path)]
    refs += [(place, target) for path, target in written.refs for place in merge.written.of(path)]
    return {"attributes": attributes, "line_map": lines, "refs": list(dict.fromkeys(refs))}


def _relink(resource: Resource, instances: _Instances) -> Resource:
    """Turn references to `aws_x.y` into references to its planned instances `aws_x.y[0]`, ..."""

    def chosen(target: str) -> list[str]:
        members = instances.of.get(target)
        if members is None or members == [target]:
            return [target]
        return instances.nearest(resource.address, target, keyed=True)

    def moved(value: Any) -> Any:
        if isinstance(value, Unknown) and value.ref is not None and value.ref in instances.of:
            member = chosen(value.ref)[0]
            return value.but(ref=member)
        if isinstance(value, dict):
            return {key: moved(item) for key, item in value.items()}
        if isinstance(value, list):
            return [moved(item) for item in value]
        return value

    # Where the plan names an instance, the source's reference to the resource adds nothing.
    exact = {(path, base_address(target)) for path, target in resource.refs if base_address(target) != target}
    links = [(path, m) for path, target in resource.refs if (path, target) not in exact for m in chosen(target)]
    return resource.model_copy(update={"refs": list(dict.fromkeys(links)), "attributes": moved(resource.attributes)})


def _misfit(plan: Plan, outdated: list[str], strangers: list[str]) -> list[Notice]:
    def warning(before: str, addresses: list[str], after: str) -> Notice:
        more = f" and {len(addresses) - MAX_SHOWN} more" if len(addresses) > MAX_SHOWN else ""
        shown = ", ".join(addresses[:MAX_SHOWN]) + more
        return Notice(kind="warning", file=plan.name, message=f"{before}: {shown}. {after}")

    notices: list[Notice] = []
    if outdated:
        notices.append(
            warning("not in the plan, scanned from the source", outdated, "The plan may be older than the files")
        )
    if strangers:
        notices.append(
            warning("in the plan but not in the scanned files", strangers, "The plan may belong to other files")
        )
    return notices

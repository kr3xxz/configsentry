"""Rule engine: load and validate rules, run each on matching resources, build findings."""

from __future__ import annotations

import hashlib
import importlib
import pkgutil
import time
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import lru_cache
from importlib import resources as package_files
from pathlib import Path
from typing import Any, NamedTuple

from ruamel.yaml import YAML
from ruamel.yaml.composer import MaxDepthExceededError
from ruamel.yaml.error import YAMLError

from configsentry.config import Config, ConfigError
from configsentry.graph import ResourceGraph, strip_indices
from configsentry.models import Finding, Location, Match, Notice, Resource, Rule
from configsentry.paths import is_within
from configsentry.rules.base import RuleContext
from configsentry.rules.builtin.secrets import search_all
from configsentry.rules.dsl import RuleLoadError, compile_rule
from configsentry.sanitize import clean, clean_line, library_warnings_off, yaml_problem

__all__ = [
    "RuleLoadError",
    "RunOutput",
    "load_builtin_rules",
    "load_rules_from_dir",
    "make_fingerprint",
    "run_rules",
    "select_rules",
]

BUILTIN_PACKAGE = "configsentry.rules.builtin"
BUILTIN_GROUPS = ("terraform_aws", "kubernetes")
MAX_RULE_NESTING = 64  # levels in a rule file; the deepest built-in rule has 10
SOURCE_OF_GROUP = {"terraform_aws": "terraform", "kubernetes": "kubernetes"}


@dataclass
class RunOutput:
    """Result of running a rule set."""

    findings: list[Finding] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    notices: list[Notice] = field(default_factory=list)
    secrets: set[str] = field(default_factory=set)
    secret_lines: dict[str, dict[int, set[str]]] = field(default_factory=dict)
    hidden_lines: dict[str, set[int]] = field(default_factory=dict)


# --------------------------------------------------------------------------- loading


def _documents(text: str, origin: str) -> list[Any]:
    """The documents of one rule file. Whatever the YAML library does with it ends as a RuleLoadError.

    A rules folder may be named by the settings file of a scanned repository, so the same care is
    taken as with that file: a nesting limit instead of Python's recursion limit, no warnings of
    the library on stderr (they quote the file as it is), and one error for every failure.
    """
    safe_loader = YAML(typ="safe", pure=True)
    safe_loader.max_depth = MAX_RULE_NESTING
    try:
        with library_warnings_off():
            return [doc for doc in safe_loader.load_all(text) if doc is not None]
    except (MaxDepthExceededError, RecursionError) as exc:
        raise RuleLoadError(
            f"{origin}: the rule file is nested too deeply (more than {MAX_RULE_NESTING} levels)"
        ) from exc
    except YAMLError as exc:
        line, reason = yaml_problem(exc)
        raise RuleLoadError(f"{origin}: not valid YAML: {f'line {line}: ' if line else ''}{reason}") from exc
    except Exception as exc:  # `!!bool maybe` ends in a KeyError, `%YAML 1.3` in an assertion
        raise RuleLoadError(f"{origin}: not valid YAML ({type(exc).__name__})") from exc


def _check_unique(rules: list[Rule]) -> None:
    seen: dict[str, str] = {}
    for rule in rules:
        if rule.id in seen:
            raise RuleLoadError(f"{rule.origin}: rule id {rule.id} is already defined in {seen[rule.id]}")
        seen[rule.id] = rule.origin


@lru_cache(maxsize=1)
def _builtin_rules() -> tuple[Rule, ...]:
    rules: list[Rule] = []
    root = package_files.files(BUILTIN_PACKAGE)
    for group in BUILTIN_GROUPS:
        folder = root.joinpath(group)
        for entry in sorted(folder.iterdir(), key=lambda e: e.name):
            if entry.name.endswith(".yaml"):
                origin = f"{group}/{entry.name}"
                for document in _documents(entry.read_text(encoding="utf-8"), origin):
                    rules.append(compile_rule(document, origin))
        package = importlib.import_module(f"{BUILTIN_PACKAGE}.{group}")
        for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda i: i.name):
            if info.name.startswith("complex_"):
                module = importlib.import_module(f"{BUILTIN_PACKAGE}.{group}.{info.name}")
                rules.extend(getattr(module, "RULES", ()))
    for extra in ("secrets", "combined"):
        module = importlib.import_module(f"{BUILTIN_PACKAGE}.{extra}")
        rules.extend(getattr(module, "RULES", ()))
    _check_unique(rules)
    return tuple(sorted(rules, key=lambda r: r.id))


def load_builtin_rules() -> list[Rule]:
    """Every rule shipped with the package (YAML and Python), sorted by id."""
    return list(_builtin_rules())


def _is_rule_file(path: Path) -> bool:
    return path.suffix.lower() in {".yaml", ".yml"} and path.is_file()


def load_rules_from_dir(folder: Path, inside: Path | None = None) -> list[Rule]:
    """Load user rules. Only `.yaml` / `.yml` files are read; no code in the folder is ever imported.

    With `inside`, the folder and its files must really lie in that directory: a link in a scanned
    repository must not make other files of this computer rules, or quote them in an error.
    """
    if inside is not None and not is_within(folder, inside):
        raise ConfigError(f"rules_dir: {folder.name} is a link that leads outside the scanned folder")
    if not folder.is_dir():
        raise RuleLoadError(f"rules folder not found: {folder}")
    rules: list[Rule] = []
    for path in sorted(folder.iterdir(), key=lambda p: p.name):
        if not _is_rule_file(path):
            continue
        if inside is not None and not is_within(path, inside):
            raise ConfigError(f"rules_dir: {path.name} is a link that leads outside the scanned folder")
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise RuleLoadError(f"{path.name}: cannot read rule file: {exc}") from exc
        for document in _documents(text, path.name):
            rules.append(compile_rule(document, path.name))
    if not rules:
        raise RuleLoadError(f"no rule in the rules folder {folder} (.yaml and .yml files directly in it are read)")
    _check_unique(rules)
    return rules


def _holds_rule_files(folder: Path) -> bool:
    try:
        return folder.is_dir() and any(_is_rule_file(entry) for entry in folder.iterdir())
    except OSError:  # a folder that may not be read
        return False


def _passed_over(folder: Path) -> list[Notice]:
    """Say which folders inside a rules folder hold rule files: only the files directly in it are read."""
    missed = sorted(entry.name for entry in folder.iterdir() if is_within(entry, folder) and _holds_rule_files(entry))
    if not missed:
        return []
    shown = clean_line(", ".join(missed[:5]) + (f" and {len(missed) - 5} more" if len(missed) > 5 else ""), 200)
    text = f"the rules folder {clean_line(folder.name, 60)} has rule files in subfolders that were not read: {shown}"
    return [Notice(kind="warning", file="", message=text)]


def _unknown_ids(config: Config, known: frozenset[str]) -> list[Notice]:
    """Say which settings name a rule that does not exist: a typing mistake, or a rule that is gone.

    In `enabled_rules` it is an error. The scan would check less than was asked for, down to nothing
    at all, and pass. Elsewhere the mistake changes nothing, and a notice says so.
    """
    missing = sorted(set(config.enabled_rules or ()) - known)
    if missing:
        raise ConfigError(f"enabled_rules names {', '.join(missing)}: there is no such rule")
    named = {
        "disabled_rules": config.disabled_rules,
        "ignore": [entry.rule for entry in config.ignore],
        "severity_overrides": config.severity_overrides,
    }
    return [
        Notice(
            kind="warning",
            file="",
            message=f"{setting} names {clean_line(rule_id, 60)}, which is not a rule; it has no effect",
        )
        for setting, ids in named.items()
        for rule_id in sorted(set(ids) - known)
    ]


class Selection(NamedTuple):
    """The rules of a scan, what is to be said about the settings, and the ids of all rules there are."""

    rules: list[Rule]
    notices: list[Notice]
    known: frozenset[str]


def _without_a_basis(config: Config, selected: list[Rule]) -> list[Notice]:
    """Combined rules that were enabled by name while a rule they are built on is not among the others."""
    chosen = {rule.id for rule in selected}
    idle = {rule.id: [need for need in rule.needs if need not in chosen] for rule in selected}
    missing = [f"{rule_id} is built on {', '.join(needs)}" for rule_id, needs in idle.items() if needs]
    if len(missing) == len(selected):
        because = f": {'; '.join(missing)}, not enabled" if missing else ""
        raise ConfigError(f"enabled_rules and disabled_rules leave no rule that can report anything{because}")
    if config.enabled_rules is None:
        return []
    return [
        Notice(kind="warning", file="", message=f"{text}, which is not enabled; it cannot report") for text in missing
    ]


def select_rules(config: Config, base: Path | None = None) -> Selection:
    """Built-in plus user rules, filtered and adjusted by the configuration."""
    rules = load_builtin_rules()
    notices: list[Notice] = []
    if config.rules_dir:
        folder = Path(config.rules_dir)
        from_settings = not folder.is_absolute() and base is not None
        if from_settings and base is not None:
            folder = base / folder
            rules = [*rules, *load_rules_from_dir(folder, inside=base)]
        else:
            rules = [*rules, *load_rules_from_dir(folder)]
        _check_unique(rules)
        notices += _passed_over(folder)
    known = frozenset(rule.id for rule in rules)
    notices += _unknown_ids(config, known)
    enabled = set(config.enabled_rules) if config.enabled_rules is not None else None
    disabled = set(config.disabled_rules)
    selected: list[Rule] = []
    for rule in rules:
        if rule.id in disabled or (enabled is not None and rule.id not in enabled):
            continue
        override = config.severity_overrides.get(rule.id)
        selected.append(replace(rule, severity=override) if override is not None else rule)
    return Selection(selected, [*notices, *_without_a_basis(config, selected)], known)


# --------------------------------------------------------------------------- running


def make_fingerprint(rule_id: str, resource_id: str, path: str, key: str, occurrence: int = 1) -> str:
    """Stable identity of a finding: no line numbers, list positions removed from the path."""
    parts = [rule_id, resource_id, strip_indices(path), key]
    if occurrence > 1:
        parts.append(f"#{occurrence}")
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]


def _finding(
    rule: Rule, resource: Resource, match: Match, occurrences: dict[tuple[str, ...], int], context: RuleContext
) -> Finding:
    line = match.line or resource.line_of(match.path)
    identity = (rule.id, resource.id, strip_indices(match.path), match.key)
    occurrences[identity] = occurrences.get(identity, 0) + 1
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        resource_id=resource.id,
        resource=resource.address,
        resource_type=resource.type,
        source=resource.source,
        location=Location(file=resource.location.file, start_line=line, end_line=line),
        message=clean_line(context.redact(match.message or f"{rule.title}: {resource.address}"), 400),
        evidence=clean_line(context.redact(match.evidence), 400),
        remediation=rule.remediation,
        fix_snippet=clean(rule.fix_snippet),
        references=list(rule.references),
        status=match.status,
        fingerprint=make_fingerprint(*identity, occurrence=occurrences[identity]),
        path=match.path,
    )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Deterministic order: severity (high first), file, line, rule, resource, path."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.location.file, f.location.start_line, f.rule_id, f.resource_id, f.path),
    )


def run_rules(
    rules: list[Rule],
    resources: list[Resource],
    graph: ResourceGraph,
    config: Config,
    *,
    strict: bool = False,
    sources: dict[str, str] | None = None,
    supplied: Iterable[str] = (),
    secrets: Iterable[str] = (),
) -> RunOutput:
    """Run every rule on the resources whose type it names. `strict` re-raises rule errors.

    `supplied` are texts that were handed in from outside the files: a secret among them is masked
    but not reported as hard-coded. `secrets` are known secret values to mask in any case.
    """
    by_type: dict[str, list[Resource]] = {}
    by_source: dict[str, list[Resource]] = {}
    for resource in resources:
        by_type.setdefault(resource.type, []).append(resource)
        by_source.setdefault(resource.source, []).append(resource)
    context = RuleContext(
        graph=graph, config=config, sources=sources or {}, secrets=set(secrets), supplied=frozenset(supplied)
    )
    output = RunOutput()
    # Before any rule, and whichever rules are switched on: every text that is shown is masked.
    output.notices.extend(search_all(resources, context, strict=strict))
    occurrences: dict[tuple[str, ...], int] = {}
    for rule in rules:
        if rule.check is None:
            continue
        started = time.perf_counter()
        if "*" in rule.resource_types:
            wanted = ("terraform", "kubernetes") if rule.source == "any" else (rule.source,)
            targets = [r for source in wanted for r in by_source.get(source, [])]
        else:
            targets = [r for type_name in rule.resource_types for r in by_type.get(type_name, [])]
        for resource in targets:
            if rule.source != "any" and resource.source != rule.source:
                continue
            try:
                for match in rule.check(resource, context):
                    output.findings.append(_finding(rule, resource, match, occurrences, context))
            except Exception as exc:  # one faulty rule must not stop the scan
                if strict:
                    raise
                output.notices.append(
                    Notice(
                        kind="warning",
                        file=resource.location.file,
                        line=resource.location.start_line,
                        message=f"rule {rule.id} failed on {resource.address} ({type(exc).__name__}); skipped",
                    )
                )
        output.timings[rule.id] = round(time.perf_counter() - started, 6)
    output.findings = sort_findings(output.findings)
    output.secrets = context.secrets
    output.secret_lines, output.hidden_lines = context.secret_lines, context.hidden_lines
    return output

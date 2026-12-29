"""The secret rules, and the one search over all resources that feeds them.

`search_all` runs once, before any rule. It goes through the values of every resource (texts are
read by `rules/secret_search.py`), finds the line each secret is written on, and keeps one detection
per secret: where the literal stands, not where a variable carries it to. Which rule reports a
detection depends on where it was found:

* Lambda environment variables              -> CS-AWS-080
* container `env` literals in workloads     -> CS-K8S-020
* ConfigMap data                            -> CS-K8S-033
* literal values of a Secret manifest       -> CS-K8S-035, once per Secret
* everywhere else, by the kind of secret    -> CS-SEC-001 .. CS-SEC-005

Secrets are never copied into a finding. Evidence shows the first four characters at most. The raw
values are only kept in memory, so that a report can mask them wherever it shows scanned text.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from configsentry.models import Match, Notice, Resource, Severity, Unknown, join_path
from configsentry.rules.base import RuleContext, python_rule
from configsentry.rules.secret_search import (
    MAX_TEXT_LENGTH,
    MIN_SECRET_LENGTH,
    decode_text,
    find_known_secrets,
    is_aws_secret,
    is_placeholder,
    is_public,
    is_reference,
    is_strong,
    is_suspicious_name,
    looks_like_secret,
    private_key_spans,
    read_json,
    repeats_its_name,
    search,
    shannon_entropy,
    spellings,
    words_of,
)
from configsentry.rules.selectors import SELECTORS, TYPE_ALIASES
from configsentry.sanitize import mask_secret

__all__ = [
    "RULES",
    "Detection",
    "detect",
    "find_known_secrets",
    "is_placeholder",
    "is_suspicious_name",
    "looks_like_secret",
    "repeats_its_name",
    "search_all",
    "secret_manifest_values",
    "shannon_entropy",
]

MAX_WALK_DEPTH = 40
MAX_LAYERS = 4  # a text inside JSON inside base64 ...
MAX_LINE_CHECKS = 2_000_000  # lines of one resource that are compared with its secrets
GAP = "${}"  # stands for an unknown piece of a text; read as a reference
SCOPES = ("general", "lambda_env", "k8s_env", "configmap")


@dataclass(frozen=True)
class Detection:
    """One secret found in a resource."""

    kind: str  # aws_key_id | aws_secret | private_key | token | generic
    path: str
    value: str
    label: str
    name: str = ""
    inside: bool = False  # the name stands in the text as well: `export DB_PASSWORD=...`
    breaks: int = -1  # line breaks before it in that text
    carrier: str = ""  # the encoded text it was found in
    body: str = ""  # what stands between the first and the last line of a private key
    line: int = 0  # where it is written; 0 when no line shows it as it is


# --------------------------------------------------------------------------- one text


def _in_text(path: str, name: str, text: str, weak: bool = False, layer: int = 0) -> list[Detection]:
    """All detections for one string value. `weak`: it may have become part of the attribute, or not."""
    stripped = text.strip()
    if not stripped:
        return []
    if layer < MAX_LAYERS:
        structure = read_json(stripped)
        if structure is not None:
            found: list[Detection] = []
            for inner_path, inner_name, leaf, unsure in _leaves(structure, path, name, weak):
                found.extend(_in_text(inner_path, inner_name, leaf, unsure, layer + 1))
            return [replace(item, breaks=-1) for item in found]
        plain = decode_text(stripped)
        if plain is not None:
            found = _in_text(path, name, plain, weak, layer + 1)
            login = re.fullmatch(r"[^:\s]+:(\S{3,})", plain.strip()) if name == "auth" else None
            if login is not None and not found and looks_like_secret(login.group(1)):
                found = [Detection("generic", path, login.group(1), "registry login", name)]
            if found:
                return [replace(item, carrier=stripped) for item in found]
    looked_at = text[:MAX_TEXT_LENGTH]
    found = []
    for item in search(looked_at):
        body = ""
        if item.kind == "private_key":
            body = next((looked_at[a:b] for a, b in private_key_spans(looked_at) if a == item.end), "")
        breaks = looked_at.count("\n", 0, item.start)
        given = item.name or name
        found.append(Detection(item.kind, path, item.value, item.label, given, bool(item.name), breaks, body=body))
    return found or _whole_value(path, name, stripped, weak)


def _whole_value(path: str, name: str, text: str, weak: bool) -> list[Detection]:
    """A detection when the name says that the value is a secret and the value looks like one."""
    if "\n" in text:
        joined = "".join(text.split())  # a key as wrapped base64
        if not is_suspicious_name(name) or re.fullmatch(r"[A-Za-z0-9+/]{32,}={0,2}", joined) is None:
            return []
    if is_aws_secret(name, text):
        return [Detection("aws_secret", path, text, "AWS secret access key", name)]
    if not is_suspicious_name(name) or not looks_like_secret(text) or is_reference(text):
        return []
    if repeats_its_name(name, text) or (weak and (not is_strong(text) or "%" in text)):
        return []
    return [Detection("generic", path, text, "hard-coded secret", name)]


# --------------------------------------------------------------------------- one resource

_Leaf = tuple[str, str, str, bool]  # path, name of the setting, text, whether it is only a guess


def _own_name(parent: str, key: str) -> str:
    """The name to judge the value of a key by: `prod` in a map `db_password` is a password too."""
    if is_suspicious_name(parent) and not is_suspicious_name(key) and is_suspicious_name(f"{parent}.{key}"):
        return f"{parent}.{key}"
    return key


def _pair_name(mapping: dict[Any, Any]) -> str:
    """The name in `{name = "DB_PASSWORD", value = "..."}`, the form of ECS, CodeBuild and Kubernetes."""
    if "value" in mapping or "Value" in mapping:
        for key in ("name", "Name", "key", "Key"):
            if isinstance(mapping.get(key), str):
                return str(mapping[key])
    return ""


def _leaves(value: Any, path: str, name: str, weak: bool = False, depth: int = 0) -> Iterator[_Leaf]:
    """Every text in a value, also in what is known of a value that is not known completely."""
    if depth > MAX_WALK_DEPTH:
        return
    if isinstance(value, str):
        if value:
            yield path, name, value, weak
    elif isinstance(value, dict):
        pair = _pair_name(value)
        points = isinstance(value.get("secretName"), str)
        for key, item in value.items():
            text = str(key)
            own = pair if pair and text in {"value", "Value"} else _own_name(name, text)
            if points and isinstance(item, str) and _OBJECT_NAME.match(item) and not is_strong(item):
                own = ""  # `passwordSecret: {secretName: login, password: db-login}`: its key in that Secret
            yield from _leaves(item, join_path(path, text), own, weak, depth + 1)
    elif isinstance(value, list | tuple):
        option = ""  # ["--password", "..."]
        for index, item in enumerate(value):
            given, option = option, ""
            if isinstance(item, str) and item.startswith("-"):
                given = ""
                option = item.lstrip("-") if "=" not in item and is_suspicious_name(item) else ""
            yield from _leaves(item, f"{path}[{index}]", given or name, weak, depth + 1)
    elif isinstance(value, Unknown):
        if value.parts is not None:
            yield path, name, "".join(GAP if part is None else part for part in value.parts), weak
        yield from _leaves(value.partial, path, name, weak, depth + 1)
        for option_value in value.options or ():
            yield from _leaves(option_value, path, name, weak, depth + 1)
        for item in value.seen:
            yield from _leaves(item, path, name, True, depth + 1)


_WORKLOADS = frozenset(TYPE_ALIASES["@workloads"])
_VALUE_IS_SECRET = {"aws_api_gateway_api_key": "api_key"}


# What an attribute says about its resource, and not about a credential.
_IDENTITY = ("name", "id", "arn", "identifier", "bucket", "function_name", "alias", "username", "user_name")


def _names_another(resource: Resource, key: str, value: Any, by_id: Mapping[str, Resource]) -> bool:
    """`output "secret" { value = aws_secretsmanager_secret.s.name }` holds the name of a resource."""
    targets = (by_id.get(target) for path, target in resource.refs if path == key)
    return isinstance(value, str) and any(
        target is not None and any(target.attributes.get(own) == value for own in _IDENTITY) for target in targets
    )


def _terraform_leaves(resource: Resource, by_id: Mapping[str, Resource]) -> Iterator[_Leaf]:
    attributes = resource.attributes
    for key, value in attributes.items():
        name = key if not _names_another(resource, key, value, by_id) else ""
        if name and resource.kind in {"variable", "output"} and key in {"default", "value"}:
            name = resource.name
            if resource.kind == "variable" and attributes.get("sensitive") is True and not is_suspicious_name(name):
                name = f"{name}.secret"
        elif key == "value" and resource.type == "aws_ssm_parameter" and attributes.get("type") == "SecureString":
            name = "secret_value"
        elif key == "value" and resource.type in _VALUE_IS_SECRET:
            name = _VALUE_IS_SECRET[resource.type]
        for path, own, text, weak in _leaves(value, key, name):
            yield path, "" if "/" in text and _names_a_secret(own, text) else own, text, weak  # `prod/db/main`


# Places in Kubernetes objects whose text names a thing, whatever the key is called.
_LABELS = re.compile(r"(?:^|\.)(?:labels|matchLabels|nodeSelector|selector)(?:\.|\[\"|$)")
_KINDS_OF_REFERENCES = frozenset(
    (
        "ExternalSecret",
        "ClusterExternalSecret",
        "PushSecret",
        "SecretStore",
        "ClusterSecretStore",
        "SecretProviderClass",
    )
)
_OBJECT_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?:/[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)?\Z")
_PATH_OF_A_SECRET = re.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+\Z")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_REAL_SECRETS = {"client", "app", "application", "jwt", "webhook", "shared", "hmac", "oauth", "session", "cookie"} | {
    "api",
    "consumer",
    "signing",
    "encryption",
}


def _names_a_secret(name: str, text: str) -> bool:
    """`auth-secret: basic-auth` gives the name of a Secret object; `clientSecret: 9f86d08...` is a secret."""
    words = words_of(name)
    if not words or words[-1] != "secret" or (len(words) > 1 and words[-2] in _REAL_SECRETS):
        return False
    if _PATH_OF_A_SECRET.match(text):
        return True
    if _OBJECT_NAME.match(text) is None or _UUID.match(text):
        return False
    return text.isalpha() or any(separator in text for separator in "-./")


def _names_a_place(resource: Resource, name: str) -> bool:
    """`secretKey: db-login` in an ExternalSecret is the name the secret has in the store."""
    return resource.type in _KINDS_OF_REFERENCES and words_of(name)[-1:] in (["key"], ["secret"])


def _kubernetes_leaves(resource: Resource) -> Iterator[_Leaf]:
    for path, name, text, weak in _leaves(resource.attributes, "", ""):
        if ".encryptedData" in path or path.startswith(("apiVersion", "kind", "metadata.name")):
            continue
        judged = name
        if (
            _LABELS.search(path)
            or "vault.hashicorp.com/" in path
            or _names_a_place(resource, name)
            or (resource.type != "ConfigMap" and not path.endswith(".value") and _names_a_secret(name, text))
        ):
            judged = ""
        yield path, judged, text, weak


def _is_lambda_environment(resource: Resource, path: str) -> bool:
    return resource.type == "aws_lambda_function" and re.match(r"environment(\[\d+\])?\.variables\b", path) is not None


def _is_configmap_data(resource: Resource, path: str) -> bool:
    return resource.type == "ConfigMap" and path.startswith(("data.", "data[", "binaryData.", "binaryData["))


def _is_secret_manifest_data(resource: Resource, path: str) -> bool:
    return resource.type == "Secret" and path.startswith(("data.", "data[", "stringData.", "stringData["))


def detect(resource: Resource, by_id: Mapping[str, Resource] | None = None) -> dict[str, list[Detection]]:
    """Detections of one resource grouped by scope: general, lambda_env, k8s_env, configmap.

    `by_id` has the resources it may refer to.
    """
    scopes: dict[str, list[Detection]] = {scope: [] for scope in SCOPES}
    seen: set[tuple[str, str, str, str, int]] = set()
    kubernetes = resource.source == "kubernetes"
    environments: tuple[str, ...] = ()
    if resource.type in _WORKLOADS:
        environments = tuple(f"{item.path}.env[" for item in SELECTORS["containers"](resource, None, ()))
    leaves = _kubernetes_leaves(resource) if kubernetes else _terraform_leaves(resource, by_id or {})
    for path, name, text, weak in leaves:
        if kubernetes and _is_secret_manifest_data(resource, path):
            # A known credential format keeps its own rule (also inside base64 `data`); every other
            # literal value of a Secret manifest is reported once per Secret by CS-K8S-035.
            carrier = "" if path.startswith("stringData") else text.strip()
            found = [
                replace(item, carrier=carrier, breaks=-1 if carrier else item.breaks)
                for item in _in_text(path, "", _manifest_plain(path, text))
                if item.kind not in {"generic", "aws_secret"}
            ]
            scope = "general"
        else:
            found = _in_text(path, name, text, weak)
            scope = "general"
            if kubernetes and path.endswith(".value") and path.startswith(environments):
                scope = "k8s_env"
            elif _is_lambda_environment(resource, path):
                scope = "lambda_env"
            elif kubernetes and _is_configmap_data(resource, path):
                scope = "configmap"
        for item in found:
            key = (item.path, item.kind, item.name, item.value, item.breaks)
            if key not in seen and not (item.kind == "generic" and item.inside and _names_a_place(resource, item.name)):
                seen.add(key)
                scopes[scope].append(item)
    return scopes


# --------------------------------------------------------------------------- the lines of a resource


class _Lines:
    """The source lines of one resource: which of them belong to an attribute, and what they show."""

    def __init__(self, resource: Resource, lines: list[str]) -> None:
        self.resource = resource
        self.lines = lines
        self.last = min(resource.location.end_line, len(lines))
        self._starts = sorted((line, path) for path, line in resource.line_map.items())
        self._numbers = [line for line, _ in self._starts]
        self._ranges: dict[str, tuple[int, int]] = {}
        self._checks = 0

    def of(self, path: str) -> tuple[int, int]:
        """First and last line of an attribute: up to the next one that is not inside it."""
        if path not in self._ranges:
            start = self.resource.line_of(path)
            index = bisect_right(self._numbers, start)
            inside = (f"{path}.", f"{path}[")
            while index < len(self._starts) and self._starts[index][1].startswith(inside):
                index += 1
            last = self._numbers[index] - 1 if index < len(self._starts) else self.last
            self._ranges[path] = (start, max(start, min(last, self.last)))
        return self._ranges[path]

    def shows(self, number: int, needles: Iterable[str]) -> bool:
        self._checks += 1
        if not 0 < number <= len(self.lines) or self._checks > MAX_LINE_CHECKS:
            return False
        return any(needle in self.lines[number - 1] for needle in needles)

    def written_on(self, item: Detection) -> int:
        """The line that holds the secret as it is or with the usual escapes; 0 when none does."""
        start, end = self.of(item.path)
        needles = _needles(item.value) | (_needles(item.carrier) if item.carrier else set())
        if item.breaks >= 0:
            for number in (start + 1 + item.breaks, start + item.breaks):  # a block of text, or one line
                if start <= number <= end and self.shows(number, needles):
                    return number
        holding = [number for number in range(start, end + 1) if self.shows(number, needles)]
        named = [number for number in holding if item.name and item.name in self.lines[number - 1]]
        return next(iter(named or holding), 0)


def _needles(text: str) -> set[str]:
    """What a line shows of a value: all of it, or the first line of a longer one."""
    first = next((line.strip() for line in text.split("\n") if len(line.strip()) >= 4), text.strip())
    return {spelling for spelling in spellings(first) if spelling}


# --------------------------------------------------------------------------- all resources


@dataclass
class _Placed:
    resource: Resource
    scope: str
    item: Detection
    lines: _Lines = field(repr=False)


def search_all(resources: Iterable[Resource], ctx: RuleContext, *, strict: bool = False) -> list[Notice]:
    """Find every secret once, for the rules and for masking, whichever rules are switched on.

    A resource with values so odd that the search fails is named in a notice; the scan goes on.
    """
    resources = list(resources)
    names = _names_in_use(resources)
    # What a plan marks as sensitive is masked, but not where it is also a name: a report must say
    # which resource a finding is about, and the name is no secret.
    ctx.secrets.difference_update([text for text in ctx.secrets if text.strip() in names])
    by_id = {resource.id: resource for resource in resources}
    notices: list[Notice] = []
    placed: list[_Placed] = []
    for resource in resources:
        lines = _Lines(resource, _source_lines(ctx, resource.location.file))
        try:
            scopes = detect(resource, by_id)
            _remember_manifest(resource, ctx, lines, names)
            for scope, items in scopes.items():
                for item in items:
                    line = lines.written_on(item)
                    placed.append(_Placed(resource, scope, replace(item, line=line), lines))
        except Exception as exc:
            if strict:
                raise
            message = f"the search for secrets failed on {resource.address} ({type(exc).__name__}); skipped"
            start = resource.location.start_line
            notices.append(Notice(kind="warning", file=resource.location.file, line=start, message=message))
    found: dict[int, dict[str, list[Detection]]] = ctx.cache.setdefault("secrets", {})
    for resource in resources:
        found[id(resource)] = {scope: [] for scope in SCOPES}
    for entry in placed:
        try:
            _remember(entry, ctx, names)
        except Exception as exc:
            if strict:
                raise
            where = entry.resource
            message = f"masking a secret of {where.address} failed ({type(exc).__name__}); its lines are hidden"
            notices.append(
                Notice(kind="warning", file=where.location.file, line=where.location.start_line, message=message)
            )
            ctx.hidden_lines.setdefault(where.location.file, set()).update(
                range(where.location.start_line, where.location.end_line + 1)
            )
    for entry in _where_written(placed, ctx.supplied):
        found[id(entry.resource)][entry.scope].append(entry.item)
    return notices


def _where_written(placed: list[_Placed], supplied: frozenset[str]) -> list[_Placed]:
    """One entry per secret. A reference in Terraform brings the value to other places; the entry
    where the literal stands is kept, and the others are not separate secrets.

    A value that was handed in from outside (a variable of a plan) and stands in no file is masked,
    but it is not hard-coded.
    """
    groups: dict[tuple[str, str], list[_Placed]] = {}
    kept: list[_Placed] = []
    passed_in = "\0".join(supplied)
    for entry in placed:
        if entry.resource.source == "terraform":
            groups.setdefault((entry.item.kind, entry.item.body or entry.item.value), []).append(entry)
        else:
            kept.append(entry)
    for group in groups.values():
        written = [entry for entry in group if entry.item.line]
        if not written and (group[0].item.body or group[0].item.value).strip() not in passed_in:
            order = lambda e: (e.resource.location.file, e.resource.line_of(e.item.path), e.item.path)  # noqa: E731
            written = [min(group, key=order)]
        kept.extend(written)
    return kept


def _names_in_use(resources: Iterable[Resource]) -> set[str]:
    """Names of resources, types and modules. A password that is also one of them masks no names."""
    names: set[str] = set()
    for resource in resources:
        names.update(re.split(r"[./\[\]\":#]+", resource.id))
        names.update((resource.name, resource.type, resource.namespace or ""))
    return names


def _source_lines(ctx: RuleContext, file: str) -> list[str]:
    lines_by_file: dict[str, list[str]] = ctx.cache.setdefault("source_lines", {})
    if file not in lines_by_file:
        lines_by_file[file] = ctx.sources.get(file, "").split("\n")
    return lines_by_file[file]


def _keep_secret(ctx: RuleContext, names: set[str], *texts: str) -> None:
    ctx.secrets.update(text for text in texts if text.strip() not in names)


def _remember(entry: _Placed, ctx: RuleContext, names: set[str]) -> None:
    """Register what must be masked wherever source text is shown."""
    item, file = entry.item, entry.resource.location.file
    if item.kind == "private_key":
        _keep_secret(ctx, names, *(line for line in item.body.split("\n") if len(line.strip()) >= 16))
    else:
        _keep_secret(ctx, names, item.value)
    _keep_secret(ctx, names, *item.carrier.split())  # YAML may have joined its lines with blanks
    if item.line:
        ctx.secret_lines.setdefault(file, {}).setdefault(item.line, set()).add(item.value)
        return
    start, end = entry.lines.of(item.path)
    if item.kind == "private_key" or end - start > 5000:
        return
    # No line shows the value as it is: it is spelt differently, or this is only a reference to it.
    for number in range(start, end + 1):
        text = entry.lines.lines[number - 1] if number <= len(entry.lines.lines) else ""
        if entry.resource.source == "kubernetes" or '"' in text:
            ctx.hidden_lines.setdefault(file, set()).add(number)


def _remember_manifest(resource: Resource, ctx: RuleContext, lines: _Lines, names: set[str]) -> None:
    for path, _, written, plain in secret_manifest_values(resource, include_known=True):
        _keep_secret(ctx, names, *(written.split() if path.startswith("data") else [written]), plain)
        for found in _in_text(path, "", plain):
            _keep_secret(ctx, names, found.value, found.carrier or found.value)
        number = lines.written_on(Detection("generic", path, plain, "", carrier=written))
        if number:
            ctx.secret_lines.setdefault(resource.location.file, {}).setdefault(number, set()).update({plain, written})


def _detections(resource: Resource, ctx: RuleContext, scope: str) -> list[Detection]:
    cache: dict[int, dict[str, list[Detection]]] = ctx.cache.setdefault("secrets", {})
    if id(resource) not in cache:
        cache[id(resource)] = detect(resource)
    return cache[id(resource)][scope]


def _digest(text: str, digits: int) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:digits]


def _key(item: Detection) -> str:
    """What makes this secret a different finding from another one at the same place.

    For a value that a person chose, only one byte of a digest goes in. That tells a new value from
    the recorded one in 255 of 256 cases, and somebody who has the fingerprint but not the file
    learns too little to test guesses with it.
    """
    digits = 2 if item.kind == "generic" else 8
    shown = f"{mask_secret(item.value)}:{len(item.value)}"
    return f"{item.kind}:{item.name}:{shown}:{_digest(item.body or item.value, digits)}"


def _matches(resource: Resource, ctx: RuleContext, scope: str, kinds: frozenset[str] | None) -> Iterable[Match]:
    for item in _detections(resource, ctx, scope):
        if kinds is not None and item.kind not in kinds:
            continue
        inner = f"{item.name} = " if item.inside else ""
        if item.kind == "private_key":
            evidence = f"{item.path} contains a PEM private key block"
        else:
            evidence = (
                f"{item.path}: {inner}{mask_secret(item.value)}"
                if inner
                else f"{item.path} = {mask_secret(item.value)}"
            )
        what = f"{'an' if item.label[:1].lower() in 'aeiou' else 'a'} {item.label}"
        if scope in {"lambda_env", "k8s_env"} and item.name:
            subject = f"environment variable {item.name} holds {what}"
        elif scope == "configmap" and item.name:
            direct = item.path.endswith((f".{item.name}", f'["{item.name}"]'))
            subject = f"key {item.name} holds {what}" if direct else f"key {item.name} in `{item.path}` holds {what}"
        else:
            subject = f"{item.label} in `{item.path}`" + (f" ({item.name})" if inner else "")
        yield Match(
            path=item.path,
            message=f"{resource.address}: {subject}",
            evidence=evidence,
            key=_key(item),
            line=item.line,
        )


# --------------------------------------------------------------------------- rules

_SECRET_REFERENCES = [
    "OWASP Application Security Verification Standard: Configuration - secret management",
    "CWE-798: Use of Hard-coded Credentials",
]


def _general(kind: str) -> Any:
    kinds = frozenset({kind})

    def check(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
        return _matches(resource, ctx, "general", kinds)

    return check


aws_key_id = python_rule(
    id="CS-SEC-001",
    title="AWS access key ID in source",
    severity=Severity.HIGH,
    category="Secrets",
    source="any",
    resource_types=["*"],
    description="""
        A string value contains an AWS access key ID: AKIA (long-term) or ASIA (temporary)
        followed by 16 upper-case letters or digits. The key used in the AWS documentation is
        ignored.
    """,
    rationale="""
        An access key ID in a repository almost always travels with its secret key, in the same
        file or in its history. Anyone who can read the repository, a fork, a CI log or the
        Terraform state can act as that identity from anywhere.
    """,
    remediation="""
        Revoke the key now (removing it from the file does not remove it from history). Give the
        workload a role instead: an instance profile, an IRSA or Pod Identity role, or OIDC
        federation for CI.
    """,
    fix_snippet="""
provider "aws" {
  region = "eu-west-1"
  # no access_key / secret_key: credentials come from the role of the runner
}
""",
    references=[
        "IAM User Guide: Security best practices in IAM - require workloads to use temporary credentials",
        *_SECRET_REFERENCES,
    ],
)(_general("aws_key_id"))

aws_secret_key = python_rule(
    id="CS-SEC-002",
    title="AWS secret access key in source",
    severity=Severity.CRITICAL,
    category="Secrets",
    source="any",
    resource_types=["*"],
    description="""
        An attribute or an assignment inside a script, named like secret_key or
        aws_secret_access_key, holds a literal 40-character AWS secret access key.
    """,
    rationale="""
        The secret key is the credential itself. With it and the key ID next to it, an attacker
        has every permission of that identity until the key is revoked.
    """,
    remediation="""
        Revoke the key immediately and review CloudTrail for its use. Replace static keys with
        roles and temporary credentials; where a secret is unavoidable, read it from Secrets
        Manager or Parameter Store at run time.
    """,
    fix_snippet="""
data "aws_secretsmanager_secret_version" "api" {
  secret_id = "prod/api/credentials"
}
""",
    references=[
        "IAM User Guide: Managing access keys for IAM users - rotating and deleting access keys",
        *_SECRET_REFERENCES,
    ],
)(_general("aws_secret"))

private_key = python_rule(
    id="CS-SEC-003",
    title="Private key embedded in source",
    severity=Severity.HIGH,
    category="Secrets",
    source="any",
    resource_types=["*"],
    description="""
        A value contains the header of a PEM private key block (RSA, EC, OpenSSH, PKCS#8,
        encrypted PKCS#8 or PGP).
    """,
    rationale="""
        Whoever reads the file can impersonate the server, the user or the signer the key
        belongs to. A passphrase only slows that down, and keys in version control stay in the
        history after they are removed.
    """,
    remediation="""
        Treat the key as compromised and replace it. Generate keys where they are used, or keep
        them in a secret store (Secrets Manager, Vault, a sealed or external secret) and
        reference them from there.
    """,
    fix_snippet="""
resource "aws_secretsmanager_secret" "deploy_key" {
  name = "ci/deploy-key"
}
# the key material is written by a controlled process, not kept in Terraform code
""",
    references=[
        "NIST SP 800-57 Part 1: Recommendation for Key Management - protection of private keys",
        *_SECRET_REFERENCES,
    ],
)(_general("private_key"))

generic_secret = python_rule(
    id="CS-SEC-004",
    title="Hard-coded password, secret or token",
    severity=Severity.HIGH,
    category="Secrets",
    source="any",
    resource_types=["*"],
    description="""
        An attribute whose name ends in a secret word (password, secret, token, api_key, ...)
        holds a literal value that is not a placeholder, a path or a reference and has enough
        variety to be a real value; or a URL carries a password. Variable defaults, locals and
        Kubernetes Secret manifests are included.
    """,
    rationale="""
        The value is readable by everyone with access to the repository and stays in its history
        and in the Terraform state. Rotating it means changing code, so it tends never to be
        rotated.
    """,
    remediation="""
        Change the credential, then supply it at run time: a sensitive variable without a default,
        a managed master password, a reference to Secrets Manager or Parameter Store, or an
        external or sealed secret for Kubernetes.
    """,
    fix_snippet="""
resource "aws_db_instance" "example" {
  # ...
  manage_master_user_password = true
}
""",
    references=[
        "Amazon RDS User Guide: Password management with Amazon RDS and AWS Secrets Manager",
        *_SECRET_REFERENCES,
    ],
)(_general("generic"))

service_token = python_rule(
    id="CS-SEC-005",
    title="Service token with a known format",
    severity=Severity.HIGH,
    category="Secrets",
    source="any",
    resource_types=["*"],
    description="""
        A value contains a token in the format of a GitHub token, a Slack token or webhook, a
        Stripe live key, a Google API key, an npm token or a JSON Web Token.
    """,
    rationale="""
        These tokens work from anywhere without further authentication. Automated scanners look
        for exactly these formats in public and leaked repositories and try them within minutes.
    """,
    remediation="""
        Revoke the token at the issuing service, then inject a new one from a secret store or the
        CI system's secret variables.
    """,
    fix_snippet="""
variable "github_token" {
  type      = string
  sensitive = true
}
""",
    references=["GitHub documentation: About secret scanning", *_SECRET_REFERENCES],
)(_general("token"))


@python_rule(
    id="CS-AWS-080",
    title="Lambda environment variable holds a secret",
    severity=Severity.HIGH,
    category="Secrets",
    source="terraform",
    resource_types=["aws_lambda_function"],
    description="""
        A variable in the function's environment block has a secret-looking name with a literal
        value, or its value has a well-known credential format.
    """,
    rationale="""
        Environment variables are shown in the Lambda console, returned by GetFunction to anyone
        with read access to the function, and stored in the Terraform code and state.
    """,
    remediation="""
        Store the value in Secrets Manager or Parameter Store, pass only its name or ARN to the
        function, and let the function read it with its execution role.
    """,
    fix_snippet="""
environment {
  variables = {
    DB_SECRET_ARN = aws_secretsmanager_secret.db.arn
  }
}
""",
    references=[
        "AWS Lambda Developer Guide: Working with Lambda environment variables - securing",
        *_SECRET_REFERENCES,
    ],
)
def lambda_environment_secret(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    return _matches(resource, ctx, "lambda_env", None)


@python_rule(
    id="CS-K8S-020",
    title="Secret value in a plain environment variable",
    severity=Severity.HIGH,
    category="Secrets",
    source="kubernetes",
    resource_types=["@workloads"],
    description="""
        A container env entry has a secret-looking name with a literal value, or its value has a
        well-known credential format.
    """,
    rationale="""
        The value is stored in the manifest, in the repository and in every copy of the pod spec:
        kubectl describe, the API server's audit log and anyone with read access to pods can see
        it. Secrets referenced by name are not exposed that way.
    """,
    remediation="""
        Put the value in a Secret (ideally managed by an external secret store) and reference it
        with valueFrom.secretKeyRef, or mount it as a file.
    """,
    fix_snippet="""
env:
  - name: DB_PASSWORD
    valueFrom:
      secretKeyRef:
        name: app-credentials
        key: password
""",
    references=[
        "CIS Kubernetes Benchmark: section 5.4 Secrets Management",
        "Kubernetes documentation: Secrets - good practices",
        *_SECRET_REFERENCES,
    ],
)
def env_literal_secret(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    return _matches(resource, ctx, "k8s_env", None)


@python_rule(
    id="CS-K8S-033",
    title="Secret-looking value stored in a ConfigMap",
    severity=Severity.MEDIUM,
    category="Secrets",
    source="kubernetes",
    resource_types=["ConfigMap"],
    description="""
        A ConfigMap key with a secret-looking name holds a literal value, a configuration file
        kept in the ConfigMap assigns one, or a value has a well-known credential format.
    """,
    rationale="""
        ConfigMaps are not treated as confidential: they are readable by more subjects than
        Secrets, are not encrypted at rest by Secret encryption, and are shown in clear text by
        common tooling.
    """,
    remediation="""
        Move the value to a Secret and reference it from the pod, leaving only non-sensitive
        settings in the ConfigMap.
    """,
    fix_snippet="""
apiVersion: v1
kind: Secret
metadata:
  name: app-credentials
type: Opaque
stringData:
  db_password: <set by your secret management process>
""",
    references=["Kubernetes documentation: ConfigMaps - not for confidential data", *_SECRET_REFERENCES],
)
def configmap_secret(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    return _matches(resource, ctx, "configmap", None)


# --------------------------------------------------------------------------- Secret manifests

# Secrets of these types carry no credential that a person put there.
_GENERATED_SECRET_TYPES = frozenset({"kubernetes.io/service-account-token", "helm.sh/release.v1"})


def _manifest_plain(path: str, text: str) -> str:
    """The plain text of a Secret manifest value: `data` is base64, `stringData` is not."""
    written = text.strip()
    if path.startswith("stringData"):
        return written
    try:
        return base64.b64decode("".join(written.split()), validate=True).decode("utf-8", "replace").strip()
    except (binascii.Error, ValueError):
        return ""  # not base64: a template that a deploy step fills in


def _is_literal(path: str, key: str, plain: str) -> bool:
    """Whether a value of a Secret is a secret that somebody wrote down."""
    if len(plain) < MIN_SECRET_LENGTH or is_public(plain) or is_reference(plain) or repeats_its_name(key, plain):
        return False
    # A placeholder somewhere in a file does not make the password on another line one.
    return not is_placeholder(plain) or bool(_in_text(path, key, plain))


def secret_manifest_values(resource: Resource, include_known: bool = False) -> list[tuple[str, str, str, str]]:
    """Literal values of a Kubernetes Secret manifest as `(path, key, text as written, plain text)`.

    Placeholders, references, certificates, empty values, values that repeat their key and `data`
    values that are not base64 are skipped. Values in a known credential format are reported by the
    format rules (CS-SEC-001, 002, 003, 005) and are returned here only with `include_known`.
    """
    if resource.source != "kubernetes" or resource.type != "Secret":
        return []
    kind = resource.attributes.get("type")
    if isinstance(kind, str) and kind in _GENERATED_SECRET_TYPES:
        return []
    found: list[tuple[str, str, str, str]] = []
    for field_name in ("data", "stringData"):
        entries = resource.attributes.get(field_name)
        for key, raw in entries.items() if isinstance(entries, dict) else ():
            if not isinstance(raw, str) or not raw.strip():
                continue
            written = raw.strip()
            plain = _manifest_plain(field_name, written)
            path = join_path(field_name, str(key))
            if not _is_literal(path, str(key), plain) or (not include_known and _only_known(plain)):
                continue
            found.append((path, str(key), written, plain))
    return found


def _only_known(text: str) -> bool:
    """Whether a value is nothing but credentials of a known format, which keep their own rules."""
    found = find_known_secrets(text)
    if not found:
        return False
    rest = list(text)
    spans = [(item.start, item.end) for item in found] + private_key_spans(text)
    spans += [match.span() for match in _KEY_LINES.finditer(text)]
    for start, end in spans:
        rest[start:end] = [" "] * (end - start)
    return not "".join(rest).strip(" \t\r\n\"',;")


_KEY_LINES = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]+-----")


@python_rule(
    id="CS-K8S-035",
    title="Secret manifest keeps its values in the repository",
    severity=Severity.HIGH,
    category="Secrets",
    source="kubernetes",
    resource_types=["Secret"],
    description="""
        A Secret manifest has literal values under data or stringData. Placeholders, template
        expressions, empty values and generated Secret types (service account tokens, Helm release
        records) are not reported. One finding per Secret.
    """,
    rationale="""
        base64 is an encoding, not encryption: whoever can read the repository, a pull request, a
        CI log or a backup of it has the credential. It also stays in the history after it is
        removed from the file, so the secret has to be rotated, not only deleted.
    """,
    remediation="""
        Keep the value out of the repository: create the Secret from a secret store (External
        Secrets Operator, Secrets Store CSI driver), or commit only an encrypted form (Sealed
        Secrets, SOPS). Rotate the value that was committed.
    """,
    fix_snippet="""
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: database
spec:
  secretStoreRef:
    name: vault
    kind: ClusterSecretStore
  target:
    name: database
  data:
    - secretKey: password
      remoteRef:
        key: prod/database
        property: password
""",
    references=[
        "Kubernetes documentation: Secrets - good practices for Kubernetes Secrets",
        "CIS Kubernetes Benchmark: section 5.4 Secrets Management",
        *_SECRET_REFERENCES,
    ],
)
def secret_manifest_literal(resource: Resource, ctx: RuleContext) -> Iterable[Match]:
    values = secret_manifest_values(resource)
    if not values:
        return
    keys = ", ".join(key for _, key, _, _ in values[:5]) + (", ..." if len(values) > 5 else "")
    count = "1 value" if len(values) == 1 else f"{len(values)} values"
    shown = "; ".join(f"{path} = {mask_secret(plain)}" for path, _, _, plain in values[:3])
    yield Match(
        path=values[0][0],
        message=f"{resource.address} keeps {count} in the manifest ({keys})",
        evidence=shown,
        key="secret-manifest:" + _digest("".join(f"{key}:{_digest(plain, 2)};" for _, key, _, plain in values), 16),
    )


RULES = [
    aws_key_id,
    aws_secret_key,
    private_key,
    generic_secret,
    service_token,
    lambda_environment_secret,
    env_literal_secret,
    configmap_secret,
    secret_manifest_literal,
]

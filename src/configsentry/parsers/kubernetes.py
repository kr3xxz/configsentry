"""Kubernetes manifest parser: safe YAML composition -> `Resource` objects with line numbers.

ruamel.yaml runs in safe, pure-Python mode and is only asked to *compose* the node graph. The
conversion to plain data happens here, which is where every key gets its line number and where
the node budget and depth limit stop alias bombs and pathological nesting.

The nesting limit is also given to the library, so that it stops while it builds the node graph.
It builds it by recursion, and without that limit a document nested a few hundred levels deep
ended either in ConfigSentry's limit or in Python's recursion limit, depending on how deep the
call stack already was: a different result from a worker process than from the command line.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.composer import MaxDepthExceededError
from ruamel.yaml.error import YAMLError
from ruamel.yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from configsentry.config import Config
from configsentry.discovery import DiscoveredFile, read_text
from configsentry.models import Location, Notice, Resource, join_path
from configsentry.sanitize import clean_line, library_warnings_off, yaml_problem

__all__ = ["CLUSTER_SCOPED_KINDS", "MAX_YAML_DEPTH", "ManifestFile", "parse_file", "parse_kubernetes"]

# The YAML library and the converter below both recurse, two stack frames per level of nesting.
# `max_depth` from the configuration is therefore honoured up to this value and no further: 200
# levels need about 400 frames, which every caller has left on Python's default stack of 1,000.
MAX_YAML_DEPTH = 200
# A `kind: List` holds its items two levels below the root of the document; they may still use
# the whole limit, as before.
_LIST_LEVELS = 2

_STR_TAG = "tag:yaml.org,2002:str"
_MERGE_TAG = "tag:yaml.org,2002:merge"
HELM_MESSAGE = "unrendered Helm template, not scanned (render it with `helm template` first)"
NOT_A_MANIFEST = "document without apiVersion/kind skipped (not a Kubernetes manifest)"
KUSTOMIZATION_FILES = frozenset({"kustomization.yaml", "kustomization.yml"})
MAX_TAB_REPAIRS = 100  # tabs after a value that are read as blank space, in one file
# The API groups of the kinds that Kubernetes itself defines. A kind of the same name in another
# group (an OpenShift `Ingress`, a Knative `Service`) is another thing and gets the group in its name.
_CORE = frozenset({""})
_APPS = frozenset({"apps", "extensions"})
BUILT_IN_GROUPS: dict[str, frozenset[str]] = {
    **dict.fromkeys(
        ("Pod", "Service", "ConfigMap", "Secret", "ServiceAccount", "Namespace", "ReplicationController"), _CORE
    ),
    **dict.fromkeys(("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"), _APPS),
    **dict.fromkeys(("Job", "CronJob"), frozenset({"batch"})),
    "Ingress": frozenset({"networking.k8s.io", "extensions"}),
    "NetworkPolicy": frozenset({"networking.k8s.io", "extensions"}),
    **dict.fromkeys(
        ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"), frozenset({"rbac.authorization.k8s.io"})
    ),
}
_TAB_PROBLEM = re.compile(r"\\t|tab", re.IGNORECASE)
_SURROGATES = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")

CLUSTER_SCOPED_KINDS = frozenset(
    {
        "APIService",
        "CertificateSigningRequest",
        "ClusterIssuer",
        "ClusterRole",
        "ClusterRoleBinding",
        "CSIDriver",
        "CSINode",
        "CustomResourceDefinition",
        "IngressClass",
        "MutatingWebhookConfiguration",
        "Namespace",
        "Node",
        "PersistentVolume",
        "PodSecurityPolicy",
        "PriorityClass",
        "RuntimeClass",
        "StorageClass",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ValidatingWebhookConfiguration",
        "VolumeAttachment",
    }
)


class _LimitExceeded(Exception):
    """The document is larger or deeper than the configured limits."""


def _too_deep(limit: int) -> str:
    return f"document is nested deeper than the limit of {limit} levels"


class _ComplexKey(Exception):
    """A mapping key is itself a collection (what unrendered `{{ ... }}` turns into)."""


class _Converter:
    """Turns composed YAML nodes into plain Python data while recording lines."""

    def __init__(self, constructor: Any, max_nodes: int, max_depth: int) -> None:
        self._constructor = constructor
        self._max_nodes = max_nodes
        self._max_depth = max_depth
        self.nodes = 0

    def convert(self, node: Node, path: str, line_map: dict[str, int], depth: int) -> Any:
        self.nodes += 1
        if self.nodes > self._max_nodes:
            raise _LimitExceeded(
                f"document exceeds the limit of {self._max_nodes} YAML nodes (alias expansion or very large file)"
            )
        if depth > self._max_depth:
            raise _LimitExceeded(_too_deep(self._max_depth))
        if isinstance(node, ScalarNode):
            return self._scalar(node)
        if isinstance(node, MappingNode):
            return self._mapping(node, path, line_map, depth)
        if isinstance(node, SequenceNode):
            items: list[Any] = []
            for index, item in enumerate(node.value):
                child = f"{path}[{index}]"
                line_map[child] = item.start_mark.line + 1
                items.append(self.convert(item, child, line_map, depth + 1))
            return items
        return None

    def _scalar(self, node: ScalarNode) -> Any:
        if str(node.tag) == _STR_TAG:
            return _whole(node.value)
        try:
            value = self._constructor.construct_object(node, deep=True)
        except RecursionError:
            raise
        except Exception:
            # Unknown or malformed tag: keep the text, construct nothing. The library has no error
            # of its own for every such value: an empty `!!int` ends in an IndexError and
            # `!!bool maybe` in a KeyError.
            return node.value
        if value is None or isinstance(value, bool | int | float):
            return value
        if isinstance(value, str):
            return _whole(value)
        return _whole(node.value)

    def _mapping(self, node: MappingNode, path: str, line_map: dict[str, int], depth: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        merges: list[Node] = []
        for key_node, value_node in node.value:
            if not isinstance(key_node, ScalarNode):
                raise _ComplexKey(key_node.start_mark.line + 1)
            if str(key_node.tag) == _MERGE_TAG:
                merges.append(value_node)
                continue
            key = _whole(str(key_node.value))
            child = join_path(path, key)
            line_map[child] = key_node.start_mark.line + 1
            out[key] = self.convert(value_node, child, line_map, depth + 1)
        if merges and depth >= self._max_depth:
            # A merged mapping is walked one level further down, also when it is empty and
            # `convert`, which holds the depth check, is never reached for it.
            raise _LimitExceeded(_too_deep(self._max_depth))
        for merged in merges:
            sources = merged.value if isinstance(merged, SequenceNode) else [merged]
            for source in sources:
                if not isinstance(source, MappingNode):
                    continue
                scratch: dict[str, int] = {}
                self.nodes += 1
                for key, value in self._mapping(source, path, scratch, depth + 1).items():
                    out.setdefault(key, value)
                for merged_path, line in scratch.items():
                    line_map.setdefault(merged_path, line)
        return out


def _peek(node: MappingNode, key: str) -> Node | None:
    for key_node, value_node in node.value:
        if isinstance(key_node, ScalarNode) and key_node.value == key:
            return value_node
    return None


def _end_line(node: Node, lines: list[str]) -> int:
    start = node.start_mark.line + 1
    end = node.end_mark.line + 1 if node.end_mark.column > 0 else node.end_mark.line
    end = min(end, len(lines))
    while end > start:
        stripped = lines[end - 1].strip()
        if stripped and not stripped.startswith("#") and stripped not in {"---", "..."}:
            break
        end -= 1
    return max(start, end)


@dataclass
class ManifestFile:
    """What one manifest file gives on its own: its text, its resources, notices about it.

    Nothing in it needs a second file, so it is the unit of work that can be done in a worker
    process (`configsentry.parallel`) and sent back.
    """

    text: str | None = None
    resources: list[Resource] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)


def _in_chart_templates(path: Path, base: Path, chart_dirs: dict[Path, bool]) -> bool:
    """True for a file below the `templates` folder of a Helm chart. `chart_dirs` caches folders."""
    directory = path.parent
    cached = chart_dirs.get(directory)
    if cached is not None:
        return cached
    result = False
    current = directory
    for _ in range(32):
        if current.name == "templates" and (current.parent / "Chart.yaml").is_file():
            result = True
            break
        if current == base or current.parent == current:
            break
        current = current.parent
    chart_dirs[directory] = result
    return result


def _whole(text: str) -> str:
    """A text with each pair of JSON escapes for one character (an emoji) joined into that character."""
    if not _SURROGATES.search(text):
        return text
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _json_stream(text: str) -> str:
    """Several JSON values one after the other, as kubectl reads them, written as YAML documents.

    A `--- ` is put in front of each value after the first, on its own line, so lines stay where they are.
    """
    decoder = json.JSONDecoder()
    starts: list[int] = []
    position = 0
    try:
        while True:
            while position < len(text) and text[position] in " \t\r\n":
                position += 1
            if position >= len(text):
                break
            starts.append(position)
            position = decoder.raw_decode(text, position)[1]
    except (ValueError, RecursionError):
        return text  # not a stream of JSON values: the YAML parser says what is wrong with it
    if len(starts) < 2:
        return text
    pieces: list[str] = []
    last = 0
    for start in starts[1:]:
        pieces += [text[last:start], "--- " if text[start - 1] == "\n" else "\n--- "]
        last = start
    return "".join([*pieces, text[last:]])


def _compose(yaml: YAML, text: str) -> tuple[list[Node], Exception | None]:
    """The documents of a text, and what stopped the library. A tab after a value, which YAML does
    not allow there and Kubernetes does, is read as a blank."""
    for _ in range(MAX_TAB_REPAIRS + 1):
        documents: list[Node] = []
        try:
            for node in yaml.compose_all(text):
                if node is not None:
                    documents.append(node)
            return documents, None
        except YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            if mark is None or not _TAB_PROBLEM.search(str(getattr(exc, "problem", ""))):
                return documents, exc
            start = text.rfind("\n", 0, mark.index) + 1
            if text[mark.index : mark.index + 1] != "\t" or not text[start : mark.index].strip():
                return documents, exc  # a tab as indentation: Kubernetes does not take that either
            text = f"{text[: mark.index]} {text[mark.index + 1 :]}"
        except Exception as exc:
            return documents, exc
    return documents, None


def parse_file(
    base: Path, item: DiscoveredFile, config: Config, chart_dirs: dict[Path, bool] | None = None
) -> ManifestFile:
    """Read one candidate file and turn its documents into resources.

    Unusable input gives a notice, never an exception. `chart_dirs` is a cache the caller may
    share between the files of one scan.
    """
    parsed = ManifestFile()
    rel = clean_line(item.rel)
    parsed.text, notice = read_text(item.path, item.rel, config)
    if notice is not None:
        parsed.notices.append(notice)
    if parsed.text is None:
        return parsed
    text = parsed.text
    templated = "{{" in text
    if templated and _in_chart_templates(item.path, base, chart_dirs if chart_dirs is not None else {}):
        parsed.notices.append(Notice(kind="not_scanned", file=rel, message=HELM_MESSAGE))
        return parsed
    if item.rel.lower().endswith(".json"):
        text = _json_stream(text.replace("\t", " "))
    text = text.replace("\n" + chr(0xFEFF), "\n")  # a byte order mark of a file that was appended
    lines = text.split("\n")

    depth_limit = min(config.max_depth, MAX_YAML_DEPTH)
    yaml = YAML(typ="safe", pure=True)
    # The library counts the root of a document as level 1, the converter below as level 0.
    yaml.max_depth = depth_limit + 1 + _LIST_LEVELS
    documents: list[Node] = []
    failure: tuple[int | None, str] | None = None
    found: list[Resource] = []
    notices: list[Notice] = []
    # The library warns on stderr about an anchor that is defined twice and about a number such as
    # `1e3` in a `%YAML 1.1` document, and quotes the file while doing so.
    with library_warnings_off():
        try:
            documents, problem = _compose(yaml, text)
            if problem is not None:
                raise problem
        except MaxDepthExceededError:  # must come before YAMLError, which it derives from
            # Same outcome as when the converter finds the limit exceeded: nothing of the file is kept.
            documents = []
            failure = (None, _too_deep(depth_limit))
            templated = False
        except YAMLError as exc:
            line, reason = yaml_problem(exc)
            failure = (line, f"YAML syntax error: {reason}")
        except RecursionError:
            failure = (None, "YAML is nested too deeply to parse")
        except Exception as exc:  # a failure of the library on hostile input must not stop the scan
            failure = (None, f"YAML could not be parsed ({type(exc).__name__})")

        converter = _Converter(yaml.constructor, config.max_yaml_nodes, depth_limit)
        try:
            for node in documents:
                _document(node, rel, lines, converter, found, notices)
        except _ComplexKey as exc:
            found, notices = [], []
            failure = (int(str(exc)), "YAML mapping keys must be plain scalars")
            templated = templated or (failure is not None and "{{" in text)
        except _LimitExceeded as exc:
            found, notices = [], []
            failure = (None, str(exc))
            templated = False
        except RecursionError:
            found, notices = [], []
            failure = (None, "YAML is nested too deeply to convert")
            templated = False

    if failure is not None and templated and not found:
        parsed.notices.append(Notice(kind="not_scanned", file=rel, message=HELM_MESSAGE))
        return parsed
    if not found and failure is None and all(notice.message == NOT_A_MANIFEST for notice in notices):
        # Some other YAML: a CI workflow, a values file, a Chart.yaml (apiVersion without kind),
        # a kustomization (kind without apiVersion). Nothing to say about it. A stray document
        # between real manifests is still reported.
        notices = []
    parsed.notices.extend(notices)
    parsed.resources = found
    if failure is not None:
        parsed.notices.append(Notice(kind="parse_error", file=rel, line=failure[0], message=failure[1]))
    return parsed


def _document(
    node: Node,
    rel: str,
    lines: list[str],
    converter: _Converter,
    found: list[Resource],
    notices: list[Notice],
    given: tuple[str, str] | None = None,
) -> None:
    start = node.start_mark.line + 1
    if isinstance(node, ScalarNode) and node.value in {"", "~", "null"}:
        return
    if not isinstance(node, MappingNode):  # a playbook, a JSON patch: some other YAML
        notices.append(Notice(kind="skipped", file=rel, line=start, message=NOT_A_MANIFEST))
        return
    kind_node = _peek(node, "kind")
    items_node = _peek(node, "items")
    if (
        isinstance(kind_node, ScalarNode)
        and str(kind_node.value).endswith("List")
        and isinstance(items_node, SequenceNode)
    ):
        # The items of a typed list (`PodList`) leave out what the list says: kubectl gives it to them.
        list_kind = str(kind_node.value)
        version = _peek(node, "apiVersion")
        given = (str(version.value) if isinstance(version, ScalarNode) else "", list_kind.removesuffix("List"))
        for item in items_node.value:
            converter.nodes += 1
            _document(item, rel, lines, converter, found, notices, given if list_kind != "List" else None)
        return

    line_map: dict[str, int] = {}
    data = converter.convert(node, "", line_map, 0)
    kustomization = (
        posixpath.basename(rel).lower() in KUSTOMIZATION_FILES and data.get("kind", "Kustomization") == "Kustomization"
    )
    if kustomization:
        given = ("kustomize.config.k8s.io/v1beta1", "Kustomization")
    if given is not None and given[0] and given[1]:
        data = {"apiVersion": data.get("apiVersion") or given[0], "kind": data.get("kind") or given[1], **data}
    api_version, kind = data.get("apiVersion"), data.get("kind")
    if not (isinstance(api_version, str) and api_version and isinstance(kind, str) and kind) or "$patch" in data:
        notices.append(Notice(kind="skipped", file=rel, line=start, message=NOT_A_MANIFEST))
        return
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    raw_name = metadata.get("name")
    if kustomization:
        raw_name = posixpath.dirname(rel) or "."
    if not isinstance(raw_name, str | int) or raw_name == "":
        generated = metadata.get("generateName")
        raw_name = f"{generated}*" if isinstance(generated, str) and generated else "unnamed"
    name = clean_line(str(raw_name), 120) or "unnamed"
    group = api_version.rpartition("/")[0] if "/" in api_version else ""
    if kind in BUILT_IN_GROUPS and group not in BUILT_IN_GROUPS[kind]:
        kind = f"{kind}.{group}"
    kind_text = clean_line(kind, 120)
    namespace: str | None = None
    if kind not in CLUSTER_SCOPED_KINDS and not kustomization:
        raw_namespace = metadata.get("namespace")
        namespace = clean_line(raw_namespace, 120) if isinstance(raw_namespace, str) and raw_namespace else "default"
    address = f"{kind_text}/{name}" if namespace is None else f"{kind_text}/{namespace}/{name}"
    found.append(
        Resource(
            id=f"{rel}:{address}",
            address=address,
            kind="manifest",
            type=kind_text,
            name=name,
            attributes=data,
            location=Location(file=rel, start_line=start, end_line=_end_line(node, lines)),
            source="kubernetes",
            namespace=namespace,
            root=posixpath.dirname(rel) or ".",
            line_map=line_map,
        )
    )


def parse_kubernetes(
    base: Path, files: list[DiscoveredFile], config: Config, parsed: Mapping[str, object] | None = None
) -> tuple[list[Resource], list[Notice], dict[str, str]]:
    """Parse every candidate manifest file. Returns resources, notices and file texts.

    `parsed` maps relative paths to `ManifestFile` results made ahead (by worker processes); a
    file that is not in it is read and parsed here by the same function.
    """
    resources: list[Resource] = []
    notices: list[Notice] = []
    sources: dict[str, str] = {}
    chart_dirs: dict[Path, bool] = {}
    ids: dict[str, int] = {}
    for item in files:
        ahead = parsed.get(item.rel) if parsed is not None else None
        result = ahead if isinstance(ahead, ManifestFile) else parse_file(base, item, config, chart_dirs)
        notices.extend(result.notices)
        if result.text is not None:
            sources[item.rel] = result.text
        for resource in result.resources:
            count = ids.get(resource.id, 0) + 1
            ids[resource.id] = count
            if count > 1:
                resource.id = f"{resource.id}#{count}"
            resources.append(resource)
    patches = _kustomize_patches(resources)
    for file in sorted({resource.location.file for resource in resources} & patches.keys()):
        message = f"Kustomize patch named in {patches[file]}: it changes its base and is not scanned on its own"
        notices.append(Notice(kind="not_scanned", file=file, message=message))
    return [r for r in resources if r.location.file not in patches], notices, sources


def _kustomize_patches(resources: list[Resource]) -> dict[str, str]:
    """The files that a kustomization names as patches, and the kustomization that names them."""
    found: dict[str, str] = {}
    for resource in resources:
        if resource.type != "Kustomization":
            continue
        folder = posixpath.dirname(resource.location.file)
        attributes = resource.attributes
        named: list[Any] = list(attributes.get("patchesStrategicMerge") or [])
        for key in ("patches", "patchesJson6902"):
            entries = attributes.get(key)
            named += (
                [entry.get("path") for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []
            )
        for path in named:
            if isinstance(path, str) and path.strip() and "\n" not in path and "://" not in path:
                found.setdefault(posixpath.normpath(posixpath.join(folder, path.strip())), resource.location.file)
    return found

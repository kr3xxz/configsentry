"""Kubernetes manifest parser tests (hand-written fixtures, line numbers asserted)."""

from __future__ import annotations

import time
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from configsentry.config import Config
from configsentry.discovery import DiscoveredFile
from configsentry.parsers import kubernetes as k8s_parser
from helpers import PARSER_FIXTURES, line_of, load

K8S = PARSER_FIXTURES / "k8s"
MULTI = K8S / "multi.yaml"


def test_multi_document_inventory_and_ids() -> None:
    loaded = load(K8S)
    multi = [r for r in loaded.resources if r.location.file == "multi.yaml"]
    assert sorted(r.address for r in multi) == ["ClusterRole/reader", "Deployment/shop/web", "Service/default/web"]
    deployment = loaded.get("Deployment/shop/web")
    assert deployment.id == "multi.yaml:Deployment/shop/web"
    assert (deployment.kind, deployment.type, deployment.name, deployment.source) == (
        "manifest",
        "Deployment",
        "web",
        "kubernetes",
    )


def test_namespace_defaults_and_cluster_scoped_kinds_have_none() -> None:
    loaded = load(K8S)
    assert loaded.get("Deployment/shop/web").namespace == "shop"
    assert loaded.get("Service/default/web").namespace == "default"
    assert loaded.get("ClusterRole/reader").namespace is None


def test_values_and_attribute_line_numbers() -> None:
    deployment = load(K8S).get("Deployment/shop/web")
    containers = deployment.attributes["spec"]["template"]["spec"]["containers"]
    assert containers[0]["securityContext"] == {"privileged": True, "runAsUser": 0}
    assert containers[1]["image"] == "busybox"
    prefix = "spec.template.spec"
    assert deployment.line_map[f"{prefix}.containers[0].securityContext.privileged"] == line_of(
        MULTI, "privileged: true"
    )
    assert deployment.line_map[f"{prefix}.containers[1]"] == line_of(MULTI, "- name: sidecar")
    assert deployment.line_map[f"{prefix}.containers[1].image"] == line_of(MULTI, "image: busybox", nth=1)
    assert deployment.line_map[f"{prefix}.initContainers[0].image"] == line_of(MULTI, "image: busybox:1.36")
    assert deployment.line_map["metadata.namespace"] == line_of(MULTI, "namespace: shop")


def test_document_location_covers_only_its_own_lines() -> None:
    loaded = load(K8S)
    deployment = loaded.get("Deployment/shop/web")
    service = loaded.get("Service/default/web")
    assert deployment.location.start_line == line_of(MULTI, "apiVersion: apps/v1")
    assert deployment.location.end_line == line_of(MULTI, "image: busybox:1.36")
    assert service.location.start_line == line_of(MULTI, "apiVersion: v1", nth=1)
    assert service.location.end_line == line_of(MULTI, "nodePort: 30080")


def test_flow_style_values_keep_their_line() -> None:
    role = load(K8S).get("ClusterRole/reader")
    assert role.attributes["rules"][0]["verbs"] == ["get", "list"]
    assert role.line_map["rules[0].verbs"] == line_of(MULTI, 'verbs: ["get", "list"]')
    assert role.line_map["rules[0].verbs[1]"] == role.line_map["rules[0].verbs"]


def test_document_without_api_version_or_kind_is_skipped_with_a_notice() -> None:
    skipped = [n for n in load(K8S).notices_of("skipped") if n.file == "multi.yaml"]
    assert len(skipped) == 1
    assert skipped[0].line == line_of(MULTI, "just: a plain document")
    assert "apiVersion" in skipped[0].message


def test_yaml_1_2_yes_stays_a_string() -> None:
    spec = load(K8S).get("Deployment/shop/web").attributes["spec"]["template"]["spec"]
    assert spec["hostNetwork"] == "yes"


def test_kind_list_is_flattened_with_line_numbers() -> None:
    listing = K8S / "list.yaml"
    loaded = load(K8S)
    pod = loaded.get("Pod/default/one")
    config_map = loaded.get("ConfigMap/tools/cfg")
    assert pod.location.start_line == line_of(listing, "- apiVersion: v1", nth=1)
    assert pod.line_map["spec.containers[0].image"] == line_of(listing, "image: nginx")
    assert config_map.location.start_line == line_of(listing, "- apiVersion: v1", nth=2)
    assert config_map.attributes["data"] == {"key": "value"}
    assert not any(r.type == "List" for r in loaded.resources)


def test_anchor_alias_and_merge_key_are_resolved() -> None:
    deployment = load(K8S).get("Deployment/default/anchored")
    assert deployment.attributes["spec"]["selector"]["matchLabels"] == {"app": "anchored", "tier": "api"}
    assert deployment.attributes["spec"]["template"]["metadata"]["labels"] == {
        "app": "anchored",
        "tier": "api",
        "extra": "1",
    }


def test_unknown_tag_is_kept_as_text_and_never_constructed() -> None:
    env = load(K8S).get("Deployment/default/anchored").attributes["spec"]["template"]["spec"]["containers"][0]["env"]
    assert env[0]["value"] == "echo hi"
    assert isinstance(env[0]["value"], str)


def test_timestamp_scalar_becomes_a_string() -> None:
    env = load(K8S).get("Deployment/default/anchored").attributes["spec"]["template"]["spec"]["containers"][0]["env"]
    assert env[1]["value"] == "2024-01-02"


def test_helm_template_inside_a_chart_is_reported_not_scanned() -> None:
    loaded = load(K8S)
    notices = [n for n in loaded.notices_of("not_scanned") if n.file == "chart/templates/deployment.yaml"]
    assert len(notices) == 1
    assert "unrendered Helm template" in notices[0].message
    assert not any(r.location.file == "chart/templates/deployment.yaml" for r in loaded.resources)


def test_chart_file_without_template_syntax_is_scanned() -> None:
    account = load(K8S).get("ServiceAccount/default/plain-in-chart")
    assert account.location.file == "chart/templates/plain.yaml"


def test_template_syntax_that_breaks_yaml_is_reported_as_helm_not_as_error() -> None:
    loaded = load(K8S)
    notices = [n for n in loaded.notices if n.file == "loose_template.yaml"]
    assert [n.kind for n in notices] == ["not_scanned"]
    assert "unrendered Helm template" in notices[0].message


def test_quoted_braces_outside_a_chart_are_plain_strings() -> None:
    config_map = load(K8S).get("ConfigMap/monitoring/alert-templates")
    assert config_map.attributes["data"]["summary"] == "{{ $labels.instance }} is down"


def test_broken_document_reports_its_line_and_keeps_earlier_documents() -> None:
    loaded = load(K8S)
    errors = [n for n in loaded.notices_of("parse_error") if n.file == "broken.yaml"]
    assert len(errors) == 1
    assert errors[0].line is not None and errors[0].line >= line_of(K8S / "broken.yaml", "labels: [unclosed")
    assert loaded.has("Pod/default/ok-before-error")
    assert not loaded.has("Pod/default/broken")


def test_chart_metadata_file_is_not_a_manifest() -> None:
    """Chart.yaml is read and ignored. Until Phase 7 it produced a 'skipped' notice in every chart."""
    loaded = load(K8S)
    assert not [r for r in loaded.resources if r.location.file == "chart/Chart.yaml"]
    assert [n.kind for n in loaded.notices if n.file == "chart/Chart.yaml"] == []


def test_json_manifest_is_parsed_with_line_numbers() -> None:
    folder = PARSER_FIXTURES / "json"
    loaded = load(folder)
    pod = loaded.get("Pod/default/json-pod")
    assert pod.location.file == "pod.json"
    assert pod.attributes["spec"]["containers"][0]["securityContext"]["privileged"] is True
    assert pod.line_map["spec.containers[0].securityContext.privileged"] == line_of(
        folder / "pod.json", '"privileged": true'
    )


def test_json_file_that_is_not_a_manifest_is_ignored_silently() -> None:
    loaded = load(PARSER_FIXTURES / "json")
    assert len(loaded.resources) == 1
    assert not loaded.notices


def test_alias_bomb_stops_at_the_node_budget_quickly(tmp_path: Path) -> None:
    lines = ["a: &a [" + ",".join(['"x"'] * 10) + "]"]
    for index in range(1, 10):
        current, previous = chr(97 + index), chr(96 + index)
        lines.append(f"{current}: &{current} [" + ",".join([f"*{previous}"] * 10) + "]")
    lines += ["apiVersion: v1", "kind: ConfigMap", "metadata: {name: bomb}", "data: {payload: *j}"]
    (tmp_path / "bomb.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (tmp_path / "ok.yaml").write_text("apiVersion: v1\nkind: Namespace\nmetadata: {name: fine}\n", encoding="utf-8")
    started = time.perf_counter()
    loaded = load(tmp_path)
    elapsed = time.perf_counter() - started
    assert elapsed < 5.0, f"took {elapsed:.1f}s"
    errors = [n for n in loaded.notices_of("parse_error") if n.file == "bomb.yaml"]
    assert len(errors) == 1 and "limit" in errors[0].message
    assert loaded.addresses() == ["Namespace/fine"]


def test_node_budget_is_configurable(tmp_path: Path) -> None:
    (tmp_path / "small.yaml").write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: small}\ndata: {a: '1', b: '2', c: '3'}\n", encoding="utf-8"
    )
    assert load(tmp_path).addresses() == ["ConfigMap/default/small"]
    limited = load(tmp_path, Config(max_yaml_nodes=5))
    assert not limited.resources
    assert limited.notices_of("parse_error")


def test_deep_nesting_is_an_error_not_a_crash(tmp_path: Path) -> None:
    depth = 5000
    (tmp_path / "deep.yaml").write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: deep}\ndata: " + "[" * depth + "]" * depth + "\n",
        encoding="utf-8",
    )
    loaded = load(tmp_path)
    assert not loaded.resources
    assert [n.kind for n in loaded.notices] == ["parse_error"]


def test_self_referencing_alias_is_an_error_not_a_hang(tmp_path: Path) -> None:
    (tmp_path / "loop.yaml").write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: loop}\ndata: &d\n  self: *d\n", encoding="utf-8"
    )
    loaded = load(tmp_path)
    assert not loaded.resources
    assert loaded.notices_of("parse_error")


def test_duplicate_objects_in_one_file_get_distinct_ids(tmp_path: Path) -> None:
    doc = "apiVersion: v1\nkind: Namespace\nmetadata: {name: twin}\n"
    (tmp_path / "twins.yaml").write_text(doc + "---\n" + doc, encoding="utf-8")
    ids = sorted(r.id for r in load(tmp_path).resources)
    assert ids == ["twins.yaml:Namespace/twin", "twins.yaml:Namespace/twin#2"]


def test_empty_and_comment_only_files_produce_nothing(tmp_path: Path) -> None:
    (tmp_path / "empty.yaml").write_bytes(b"")
    (tmp_path / "comment.yml").write_text("# nothing here\n", encoding="utf-8")
    (tmp_path / "separator.yaml").write_text("---\n---\n", encoding="utf-8")
    loaded = load(tmp_path)
    assert not loaded.resources
    assert not loaded.notices


def test_hostile_name_is_stripped_of_control_characters(tmp_path: Path) -> None:
    (tmp_path / "evil.yaml").write_text(
        'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: "bad\\e[31mred\\u202Eflip"\n', encoding="utf-8"
    )
    namespace = load(tmp_path).resources[0]
    assert "\x1b" not in namespace.id and chr(0x202E) not in namespace.id
    assert namespace.name == "bad[31mredflip"


def test_resource_root_is_the_directory_of_its_file() -> None:
    loaded = load(K8S)
    assert loaded.get("ServiceAccount/default/plain-in-chart").root == "chart/templates"
    assert loaded.get("Deployment/shop/web").root == "."


def test_yaml_file_that_is_not_a_manifest_is_ignored_silently(tmp_path: Path) -> None:
    """Phase 7: CI workflows and other YAML gave 4 to 16 'skipped' notices per real repository."""
    (tmp_path / "workflow.yml").write_text("name: build\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
    (tmp_path / "values.yaml").write_text("replicaCount: 2\n---\nimage:\n  tag: 1.2.3\n")
    loaded = load(tmp_path)
    assert loaded.resources == [] and loaded.notices == []


def test_chart_and_kustomization_files_are_not_reported_either(tmp_path: Path) -> None:
    """Kubernetes Goat and microservices-demo: Chart.yaml has an apiVersion and no kind. A
    kustomization is read for the patches it names, the image tags it sets and its literals."""
    (tmp_path / "Chart.yaml").write_text("apiVersion: v2\nname: demo\nversion: 0.1.0\n")
    (tmp_path / "kustomization.yaml").write_text("kind: Kustomization\nresources:\n  - deployment.yaml\n")
    loaded = load(tmp_path)
    assert loaded.notices == []
    assert [(r.type, r.address) for r in loaded.resources] == [("Kustomization", "Kustomization/.")]


# --------------------------------------------------------------------------- nesting limits
#
# A document that is nested too deeply must be rejected by ConfigSentry's own limit, never by
# Python's recursion limit: how much stack is left depends on who calls the parser, and a worker
# process calls it from a different depth than the command line does. Before this was enforced, a
# two-document file whose second document was nested about 460 to 490 levels gave no resource from
# one call stack and its first document's resource from another.

FIRST = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: first\nspec:\n  containers:\n    - name: app\n      image: nginx\n"
)
DEEP_HEAD = "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: deep\ndata:\n"
TOO_DEEP = ("parse_error", None, "document is nested deeper than the limit of 100 levels")
STACKS = (0, 150, 400)  # extra frames between the test and the parser


def _flow_sequences(levels: int) -> str:
    return "  x: " + "[" * levels + "]" * levels + "\n"


def _flow_mappings(levels: int) -> str:
    return "  x: " + "{a: " * levels + "1" + "}" * levels + "\n"


def _block_mappings(levels: int) -> str:
    lines = ["  " + " " * level + "a:" for level in range(levels)]
    return "\n".join([*lines, "  " + " " * levels + "b: 1"]) + "\n"


def _compact_sequences(levels: int) -> str:
    return "  x:\n    " + "- " * levels + "a\n"


SHAPES: dict[str, Callable[[int], str]] = {
    "flow sequences": _flow_sequences,
    "flow mappings": _flow_mappings,
    "block mappings": _block_mappings,
    "compact sequences": _compact_sequences,
}


def _from_a_deeper_stack(frames: int, function: Callable[..., Any], *args: Any) -> Any:
    if frames <= 0:
        return function(*args)
    return _from_a_deeper_stack(frames - 1, function, *args)


def _outcome(folder: Path, text: str, config: Config | None = None, frames: int = 0) -> tuple[list[str], list[Any]]:
    """Resources and notices of one file, parsed from a call stack `frames` deeper than this one."""
    path = folder / "doc.yaml"
    path.write_text(text, encoding="utf-8")
    item = DiscoveredFile(path=path, rel="doc.yaml", kind="kubernetes")
    parsed = _from_a_deeper_stack(frames, k8s_parser.parse_file, folder, item, config or Config())
    notices = [(notice.kind, notice.line, notice.message) for notice in parsed.notices]
    return [resource.address for resource in parsed.resources], notices


@pytest.mark.parametrize("levels", [100, 150, 330, 462, 476, 490, 520, 700])
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_nesting_past_the_limit_is_rejected_the_same_way_from_any_stack_depth(
    tmp_path: Path, shape: str, levels: int
) -> None:
    text = FIRST + DEEP_HEAD + SHAPES[shape](levels)
    outcomes = [_outcome(tmp_path, text, frames=frames) for frames in STACKS]
    assert outcomes[0] == ([], [TOO_DEEP]), "the file is dropped as a whole and the limit is the reason"
    assert outcomes[1] == outcomes[0] and outcomes[2] == outcomes[0]


def test_the_nesting_limit_is_exact_and_configurable(tmp_path: Path) -> None:
    """`data.x` is two levels below the root of the document, so 99 brackets end at level 100."""
    both = ["Pod/default/first", "ConfigMap/default/deep"]
    assert _outcome(tmp_path, FIRST + DEEP_HEAD + _flow_sequences(99)) == (both, [])
    assert _outcome(tmp_path, FIRST + DEEP_HEAD + _flow_sequences(100)) == ([], [TOO_DEEP])
    small = Config(max_depth=10)
    assert _outcome(tmp_path, FIRST + DEEP_HEAD + _flow_sequences(9), small) == (both, [])
    limit = ("parse_error", None, "document is nested deeper than the limit of 10 levels")
    assert _outcome(tmp_path, FIRST + DEEP_HEAD + _flow_sequences(10), small) == ([], [limit])


def _list_of(inner: str, lists: int = 1) -> str:
    for _ in range(lists):
        inner = "{apiVersion: v1, kind: List, items: [" + inner + "]}"
    return inner + "\n"


def test_the_items_of_a_list_may_use_the_whole_limit(tmp_path: Path) -> None:
    def item(brackets: int) -> str:
        return (
            "{apiVersion: v1, kind: ConfigMap, metadata: {name: inner}, data: {x: "
            + "[" * brackets
            + "]" * brackets
            + "}}"
        )

    assert _outcome(tmp_path, _list_of(item(99))) == (["ConfigMap/default/inner"], [])
    assert _outcome(tmp_path, _list_of(item(100))) == ([], [TOO_DEEP])


@pytest.mark.parametrize("lists", [20, 60, 200, 230, 400])
def test_lists_inside_lists_count_towards_the_nesting_limit(tmp_path: Path, lists: int) -> None:
    """Each `kind: List` adds two levels. Unlimited, 200 of them worked or failed depending on the stack."""
    text = _list_of("{apiVersion: v1, kind: ConfigMap, metadata: {name: inner}}", lists)
    outcomes = [_outcome(tmp_path, text, frames=frames) for frames in STACKS]
    expected = (["ConfigMap/default/inner"], []) if lists == 20 else ([], [TOO_DEEP])
    assert outcomes == [expected, expected, expected]


@pytest.mark.parametrize("levels", [190, 200, 476, 3000])
def test_a_limit_set_higher_than_python_can_recurse_is_capped(tmp_path: Path, levels: int) -> None:
    """`max_depth: 5000` cannot be honoured: the YAML library needs two stack frames per level."""
    config = Config(max_depth=5000)
    text = FIRST + DEEP_HEAD + _flow_sequences(levels)
    outcomes = [_outcome(tmp_path, text, config, frames) for frames in (0, 150, 300)]
    capped = ("parse_error", None, f"document is nested deeper than the limit of {k8s_parser.MAX_YAML_DEPTH} levels")
    expected = (["Pod/default/first", "ConfigMap/default/deep"], []) if levels == 190 else ([], [capped])
    assert k8s_parser.MAX_YAML_DEPTH == 200
    assert outcomes == [expected, expected, expected]


def _merge_chain(anchors: int) -> str:
    lines = ["apiVersion: v1", "kind: ConfigMap", "metadata:", "  name: chain", "anchors:", "  a0: &a0 {}"]
    for index in range(1, anchors + 1):
        lines.append(f"  a{index}: &a{index} {{<<: *a{index - 1}}}")
    lines.append(f"data: *a{anchors}")
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("anchors", [50, 150, 700, 950])
def test_merge_chains_count_towards_the_nesting_limit(tmp_path: Path, anchors: int) -> None:
    """A mapping that merges a mapping that merges a mapping ... is followed by recursion too.

    With the default node budget the budget ends such a chain at about 450 links. With a larger
    budget only Python's recursion limit ended it, sooner or later depending on the call stack.
    """
    config = Config(max_yaml_nodes=50_000_000)
    outcomes = [_outcome(tmp_path, _merge_chain(anchors), config, frames) for frames in STACKS]
    expected = (["ConfigMap/default/chain"], []) if anchors == 50 else ([], [TOO_DEEP])
    assert outcomes == [expected, expected, expected]


def test_a_reused_anchor_is_not_reported_by_a_python_warning(tmp_path: Path) -> None:
    """YAML allows an anchor to be defined again. The library warned about it on stderr, quoting
    two lines of the scanned file, once per process: once from one process, several times from
    worker processes."""
    text = "a: &x one\nb: &x two\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: again\ndata:\n  c: *x\n"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        outcome = _outcome(tmp_path, text)
    assert outcome == (["ConfigMap/default/again"], [])
    assert [str(warning.message) for warning in caught] == []


# --------------------------------------------------------------------------- failures of the library
#
# The YAML library reads text that nobody has checked. Whatever it makes of it has to end as a
# value, as a notice about that one file, or as nothing. It must not end as an exception that
# stops the scan, nor as a message of the library's own on the terminal: such a message quotes
# the file as it is, and Python prints it once per process.

BACKSLASH = chr(0x5C)
CONFIG_MAP = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: odd\ndata:\n"
ODD_VALUES = {
    "a boolean that is neither": ('!!bool "maybe"', "maybe"),
    "a hexadecimal prefix alone": ('!!int "0x"', "0x"),
    "an empty boolean": ('!!bool ""', ""),
    "an empty float": ('!!float ""', ""),
    "an empty integer": ('!!int ""', ""),
    "an underscore as an integer": ('!!int "_"', "_"),
}


@pytest.mark.parametrize("case", sorted(ODD_VALUES))
def test_a_tagged_value_the_library_cannot_construct_stays_text(tmp_path: Path, case: str) -> None:
    """Four of these six made the library raise an IndexError or a KeyError, and the scan ended."""
    written, kept = ODD_VALUES[case]
    (tmp_path / "odd.yaml").write_text(CONFIG_MAP + f"  x: {written}\n  y: fine\n", encoding="utf-8")
    loaded = load(tmp_path)
    assert loaded.notices == []
    assert loaded.get("ConfigMap/default/odd").attributes["data"] == {"x": kept, "y": "fine"}


def test_a_yaml_version_the_library_refuses_is_a_parse_error_not_a_crash(tmp_path: Path) -> None:
    """`%YAML 1.3` trips an assertion inside the library."""
    text = "%YAML 1.3\n---\n" + CONFIG_MAP + "  x: 1\n"
    refused = ("parse_error", None, "YAML could not be parsed (AssertionError)")
    assert _outcome(tmp_path, text) == ([], [refused])
    assert _outcome(tmp_path, FIRST + "...\n" + text) == (["Pod/default/first"], [refused]), (
        "as with a syntax error, the documents before it are kept"
    )


def test_a_number_written_the_yaml_1_1_way_makes_no_python_warning(tmp_path: Path) -> None:
    """In a `%YAML 1.1` document the library warned about `1e3` (no dot) and quoted the value.

    A value tagged as a float is quoted the same way whatever it contains: here an escape
    sequence that sets the title of a terminal window.
    """
    hostile = chr(0x1B) + "]0;title" + chr(0x07) + " 1 e"
    quoted = f'"{BACKSLASH}e]0;title{BACKSLASH}a 1 e"'
    text = "%YAML 1.1\n---\n" + CONFIG_MAP + f"  x: 1e3\n  y: !!float {quoted}\n"
    (tmp_path / "old.yaml").write_text(text, encoding="utf-8")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = load(tmp_path)
    assert loaded.notices == []
    assert loaded.get("ConfigMap/default/odd").attributes["data"] == {"x": 1000.0, "y": hostile}
    assert [str(warning.message) for warning in caught] == []

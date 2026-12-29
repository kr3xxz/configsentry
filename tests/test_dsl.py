"""Declarative rule language: paths, operators and three-valued logic."""

from __future__ import annotations

from typing import Any

import pytest

from configsentry.models import Location, Resource, Unknown
from configsentry.rules.dsl import WILDCARD, RuleLoadError, check_condition, compile_rule, parse_path, resolve_path

U = Unknown("test value")
PARTLY = Unknown("interpolated", parts=("arn:aws:s3:::", None, "/*"))


def tri(condition: dict[str, Any], value: Any) -> str:
    return check_condition(condition, value).name


# --------------------------------------------------------------------------- paths


def test_parse_path_segments() -> None:
    assert parse_path('a.b[0][*]["x.y/z"].c-d') == ("a", "b", 0, WILDCARD, "x.y/z", "c-d")
    assert parse_path("") == ()


@pytest.mark.parametrize("bad", ["a..b", "a[", "a[x]", 'a["unterminated', ".a"])
def test_parse_path_rejects_malformed_paths(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_path(bad)


def test_resolve_reports_concrete_paths() -> None:
    value = {"spec": {"containers": [{"name": "a", "ports": [{"p": 1}, {"p": 2}]}, {"name": "b"}]}}
    found = [(r.path, r.value) for r in resolve_path(value, "spec.containers[*].ports[*].p")]
    assert found == [("spec.containers[0].ports[0].p", 1), ("spec.containers[0].ports[1].p", 2)]


def test_resolve_steps_through_lists_without_an_index() -> None:
    value = {"ingress": [{"from_port": 22}, {"from_port": 443}]}
    assert [(r.path, r.value) for r in resolve_path(value, "ingress.from_port")] == [
        ("ingress[0].from_port", 22),
        ("ingress[1].from_port", 443),
    ]


def test_resolve_marks_an_unknown_parent_as_incomplete() -> None:
    results = resolve_path({"a": U}, "a.b.c")
    assert len(results) == 1 and results[0].value is U and not results[0].complete


def test_resolve_quoted_keys_round_trip() -> None:
    value = {"metadata": {"annotations": {"example.com/key": "v"}}}
    results = resolve_path(value, 'metadata.annotations["example.com/key"]')
    assert [(r.path, r.value) for r in results] == [('metadata.annotations["example.com/key"]', "v")]


# --------------------------------------------------------------------------- leaf operators


@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        ({"path": "a", "equals": 1}, {"a": 1}, "TRUE"),
        ({"path": "a", "equals": 1}, {"a": "1"}, "TRUE"),
        ({"path": "a", "equals": "-1"}, {"a": -1}, "TRUE"),
        ({"path": "a", "equals": True}, {"a": True}, "TRUE"),
        ({"path": "a", "equals": True}, {"a": "true"}, "TRUE"),
        ({"path": "a", "equals": True}, {"a": "yes"}, "TRUE"),
        ({"path": "a", "equals": True}, {"a": "false"}, "FALSE"),
        ({"path": "a", "equals": True}, {"a": "no"}, "FALSE"),
        ({"path": "a", "equals": True}, {"a": 1}, "FALSE"),
        ({"path": "a", "equals": 0}, {"a": False}, "FALSE"),
        ({"path": "a", "equals": "x"}, {"a": "X"}, "FALSE"),
        ({"path": "a", "equals": "x", "ignore_case": True}, {"a": "X"}, "TRUE"),
        ({"path": "a", "equals": 1}, {}, "FALSE"),
        ({"path": "a", "equals": 1, "if_missing": "unsafe"}, {}, "TRUE"),
        ({"path": "a", "equals": 1, "if_missing": "unknown"}, {}, "UNKNOWN"),
        ({"path": "a", "equals": 1}, {"a": None}, "FALSE"),
        ({"path": "a", "equals": 1}, {"a": U}, "UNKNOWN"),
        ({"path": "a", "equals": "*"}, {"a": PARTLY}, "FALSE"),
        ({"path": "a", "equals": "arn:aws:s3:::b/*"}, {"a": PARTLY}, "UNKNOWN"),
        ({"path": "a", "not_equals": True}, {"a": False}, "TRUE"),
        ({"path": "a", "not_equals": True}, {"a": True}, "FALSE"),
        ({"path": "a", "not_equals": True}, {}, "FALSE"),
        ({"path": "a", "not_equals": True, "if_missing": "unsafe"}, {}, "TRUE"),
        ({"path": "a", "not_equals": True}, {"a": U}, "UNKNOWN"),
        ({"path": "a", "not_equals": "*"}, {"a": PARTLY}, "TRUE"),
        ({"path": "a", "in": ["x", "y"]}, {"a": "y"}, "TRUE"),
        ({"path": "a", "in": ["x", "y"]}, {"a": "z"}, "FALSE"),
        ({"path": "a", "not_in": ["x", "y"]}, {"a": "z"}, "TRUE"),
        ({"path": "a", "not_in": ["x", "y"]}, {"a": "x"}, "FALSE"),
        ({"path": "a", "exists": True}, {"a": 0}, "TRUE"),
        ({"path": "a", "exists": True}, {}, "FALSE"),
        ({"path": "a", "exists": True}, {"a": None}, "FALSE"),
        ({"path": "a", "exists": True}, {"a": U}, "TRUE"),
        ({"path": "a.b", "exists": True}, {"a": U}, "UNKNOWN"),
        ({"path": "a", "exists": False}, {}, "TRUE"),
        ({"path": "a", "missing": True}, {}, "TRUE"),
        ({"path": "a", "missing": True}, {"a": []}, "FALSE"),
        ({"path": "a.b", "missing": True}, {"a": U}, "UNKNOWN"),
        ({"path": "a", "contains": "*"}, {"a": ["x", "*"]}, "TRUE"),
        ({"path": "a", "contains": "*"}, {"a": ["x", "y"]}, "FALSE"),
        ({"path": "a", "contains": "*"}, {"a": ["x", U]}, "UNKNOWN"),
        ({"path": "a", "contains": "*"}, {"a": [U, "*"]}, "TRUE"),
        ({"path": "a", "contains": "*"}, {"a": ["x", PARTLY]}, "FALSE"),
        ({"path": "a", "contains": "*"}, {"a": "*"}, "TRUE"),
        ({"path": "a", "contains": "k"}, {"a": {"k": 1}}, "TRUE"),
        ({"path": "a", "contains": "ALL", "ignore_case": True}, {"a": ["all"]}, "TRUE"),
        ({"path": "a", "contains": "ALL"}, {"a": ["all"]}, "FALSE"),
        ({"path": "a", "contains": "*"}, {}, "FALSE"),
        ({"path": "a", "regex": "^ab+$"}, {"a": "abbb"}, "TRUE"),
        ({"path": "a", "regex": "^ab+$"}, {"a": "ac"}, "FALSE"),
        ({"path": "a", "regex": "^x"}, {"a": ["y", "xz"]}, "TRUE"),
        ({"path": "a", "regex": "^x"}, {"a": ["y", U]}, "UNKNOWN"),
        ({"path": "a", "regex": "(?i)^sys_admin$"}, {"a": ["SYS_ADMIN"]}, "TRUE"),
        ({"path": "a", "not_regex": "^x"}, {"a": "y"}, "TRUE"),
        ({"path": "a", "not_regex": "^x"}, {"a": "xy"}, "FALSE"),
        ({"path": "a", "lt": 7}, {"a": 3}, "TRUE"),
        ({"path": "a", "lt": 7}, {"a": "30"}, "FALSE"),
        ({"path": "a", "lt": 7}, {"a": "3"}, "TRUE"),
        ({"path": "a", "lt": 7}, {"a": "abc"}, "FALSE"),
        ({"path": "a", "lt": 7}, {"a": U}, "UNKNOWN"),
        ({"path": "a", "lte": 7}, {"a": 7}, "TRUE"),
        ({"path": "a", "gt": 7}, {"a": 7}, "FALSE"),
        ({"path": "a", "gte": 7}, {"a": 7}, "TRUE"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"]}, {"a": ["10.0.0.0/8"]}, "FALSE"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0", "::/0"]}, {"a": ["10.0.0.0/8", "::/0"]}, "TRUE"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"]}, {"a": "0.0.0.0/0"}, "TRUE"),
        ({"path": "a", "cidr_contains_any": ["10.1.2.0/24"]}, {"a": ["10.0.0.0/8"]}, "TRUE"),
        ({"path": "a", "cidr_contains_any": ["10.0.0.0/8"]}, {"a": ["10.1.2.0/24"]}, "FALSE"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"]}, {"a": [U]}, "UNKNOWN"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"]}, {"a": [U, "0.0.0.0/0"]}, "TRUE"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"]}, {"a": ["not-a-cidr"]}, "FALSE"),
        (
            {"path": "a", "cidr_contains_any": ["0.0.0.0/0"]},
            {"a": ["0.0.0.0/00"]},
            "TRUE",
        ),  # zero-padded prefix is still /0
        (
            {"path": "a", "cidr_covers_any": ["0.0.0.0/0"]},
            {"a": ["0.0.0.0/1", "128.0.0.0/1"]},
            "TRUE",
        ),
        (
            {"path": "a", "cidr_covers_any": ["::/0"]},
            {"a": ["::/1", "8000::/1"]},
            "TRUE",
        ),
        (
            {"path": "a", "cidr_covers_any": ["0.0.0.0/0"]},
            {"a": ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2"]},
            "FALSE",
        ),
        (
            {"path": "a", "cidr_covers_any": ["0.0.0.0/0"]},
            {"a": [U, "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2"]},
            "UNKNOWN",
        ),
        (
            {"path": "a", "cidr_covers_any": ["0.0.0.0/0"]},
            {"a": [U, "0.0.0.0/1", "128.0.0.0/1"]},
            "TRUE",
        ),
    ],
)
def test_leaf_operators(condition: dict[str, Any], value: Any, expected: str) -> None:
    assert tri(condition, value) == expected


@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        ({"path": "c[*].p", "equals": True}, {"c": [{"p": False}, {"p": True}]}, "TRUE"),
        ({"path": "c[*].p", "equals": True, "quantifier": "all"}, {"c": [{"p": False}, {"p": True}]}, "FALSE"),
        ({"path": "c[*].p", "equals": True, "quantifier": "all"}, {"c": [{"p": True}, {"p": True}]}, "TRUE"),
        ({"path": "c[*].p", "equals": True, "quantifier": "all"}, {"c": [{"p": True}, {"p": U}]}, "UNKNOWN"),
        ({"path": "c.p", "equals": True}, {"c": [{"p": True}]}, "TRUE"),
        ({"path": "c[1].p", "equals": True}, {"c": [{"p": False}, {"p": True}]}, "TRUE"),
        ({"path": "c[5].p", "equals": True}, {"c": [{"p": True}]}, "FALSE"),
        ({"path": 'm["a.b/c"]', "equals": 1}, {"m": {"a.b/c": 1}}, "TRUE"),
        ({"path": "c[*].p", "equals": True}, {"c": U}, "UNKNOWN"),
    ],
)
def test_wildcards_and_quantifiers(condition: dict[str, Any], value: Any, expected: str) -> None:
    assert tri(condition, value) == expected


# --------------------------------------------------------------------------- three-valued logic

T = {"path": "t", "equals": 1}
F = {"path": "f", "equals": 1}
X = {"path": "u", "equals": 1}
VALUE = {"t": 1, "f": 0, "u": U}


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"all": [T, T]}, "TRUE"),
        ({"all": [T, X]}, "UNKNOWN"),
        ({"all": [F, X]}, "FALSE"),
        ({"all": [X, F]}, "FALSE"),
        ({"all": [T, F]}, "FALSE"),
        ({"any": [F, F]}, "FALSE"),
        ({"any": [F, X]}, "UNKNOWN"),
        ({"any": [X, T]}, "TRUE"),
        ({"any": [T, F]}, "TRUE"),
        ({"not": T}, "FALSE"),
        ({"not": F}, "TRUE"),
        ({"not": X}, "UNKNOWN"),
        ({"all": [T, {"not": {"any": [F, X]}}]}, "UNKNOWN"),
        ({"all": [T, {"not": {"any": [F, F]}}]}, "TRUE"),
    ],
)
def test_three_valued_composites(condition: dict[str, Any], expected: str) -> None:
    assert tri(condition, VALUE) == expected


PORTS = {"from": "f", "to": "t", "protocol": "p", "ports": [22]}


@pytest.mark.parametrize(
    ("options", "value", "expected"),
    [
        (PORTS, {"f": 22, "t": 22, "p": "tcp"}, "TRUE"),
        (PORTS, {"f": 20, "t": 25, "p": "tcp"}, "TRUE"),
        (PORTS, {"f": 2222, "t": 2222, "p": "tcp"}, "FALSE"),
        (PORTS, {"f": 23, "t": 21, "p": "tcp"}, "FALSE"),
        (PORTS, {"f": 0, "t": 0, "p": "-1"}, "TRUE"),
        (PORTS, {"f": 0, "t": 0, "p": -1}, "TRUE"),
        (PORTS, {"f": 0, "t": 65535, "p": "tcp"}, "TRUE"),
        (PORTS, {"f": 22, "t": 22, "p": "icmp"}, "FALSE"),
        (PORTS, {"f": U, "t": 22, "p": "tcp"}, "UNKNOWN"),
        (PORTS, {"f": 22, "t": 22, "p": U}, "UNKNOWN"),
        (PORTS, {"f": "22", "t": "22", "p": "6"}, "TRUE"),
        ({**PORTS, "protocols": ["tcp"]}, {"f": 22, "t": 22, "p": "udp"}, "FALSE"),
        ({**PORTS, "protocols": ["tcp"]}, {"f": 22, "t": 22, "p": "TCP"}, "TRUE"),
        ({**PORTS, "protocols": ["tcp"]}, {"f": "22", "t": "22", "p": "6"}, "TRUE"),
        ({**PORTS, "protocols": ["tcp"]}, {"f": 22, "t": 22, "p": "17"}, "FALSE"),
        ({**PORTS, "ports": [3306, 5432]}, {"f": 5000, "t": 6000, "p": "tcp"}, "TRUE"),
        (PORTS, {"t": 22, "p": "tcp"}, "FALSE"),
    ],
)
def test_port_range_overlaps(options: dict[str, Any], value: Any, expected: str) -> None:
    assert tri({"port_range_overlaps": options}, value) == expected


# --------------------------------------------------------------------------- schema

VALID_RULE: dict[str, Any] = {
    "id": "CS-TST-001",
    "title": "Test rule",
    "severity": "LOW",
    "category": "Encryption",
    "source": "terraform",
    "resource_types": ["aws_thing"],
    "description": "d",
    "rationale": "r",
    "remediation": "m",
    "fix_snippet": "x = true",
    "references": ["ref"],
    "fail_when": {"path": "x", "not_equals": True, "if_missing": "unsafe"},
}


def test_valid_rule_compiles() -> None:
    rule = compile_rule(dict(VALID_RULE), "inline.yaml")
    assert rule.id == "CS-TST-001" and rule.resource_types == ("aws_thing",)


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "URGENT"},
        {"id": "bad id"},
        {"category": "Made Up"},
        {"source": "pulumi"},
        {"resource_types": []},
        {"fail_when": {"path": "x", "frobnicates": 1}},
        {"fail_when": {"path": "x", "equals": 1, "regex": "a"}},
        {"fail_when": {"equals": 1}},
        {"fail_when": {"path": "x", "equals": 1, "if_missing": "maybe"}},
        {"fail_when": {"path": "x", "regex": "(unclosed"}},
        {"fail_when": {"path": "a..b", "equals": 1}},
        {"fail_when": {"all": []}},
        {"for_each": "@no_such_selector"},
        {"unexpected_field": True},
    ],
)
def test_invalid_rule_is_rejected_with_the_file_name(change: dict[str, Any]) -> None:
    document = {**VALID_RULE, **change}
    with pytest.raises(RuleLoadError) as error:
        compile_rule(document, "broken.yaml")
    assert "broken.yaml" in str(error.value)


@pytest.mark.parametrize("spelling", ["critical", "Critical", "CRITICAL", " critical "])
def test_severity_in_a_rule_file_is_not_case_sensitive(spelling: str) -> None:
    rule = compile_rule({**VALID_RULE, "severity": spelling}, "inline.yaml")
    assert rule.severity.value == "CRITICAL"


def test_missing_required_field_is_rejected() -> None:
    document = {k: v for k, v in VALID_RULE.items() if k != "remediation"}
    with pytest.raises(RuleLoadError, match="remediation"):
        compile_rule(document, "broken.yaml")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"blocks": [{"encrypted": True}, {"size": 5}]}, "TRUE"),  # the second block lacks the attribute
        ({"blocks": [{"encrypted": True}, {"encrypted": "true"}]}, "FALSE"),
        ({"blocks": [{"encrypted": False}]}, "TRUE"),
        ({"blocks": []}, "FALSE"),
        ({}, "FALSE"),
        ({"blocks": [{"encrypted": U}]}, "UNKNOWN"),
        ({"blocks": [{"encrypted": U}, {"encrypted": False}]}, "TRUE"),
        ({"blocks": U}, "UNKNOWN"),
    ],
)
def test_any_item_checks_each_element_on_its_own(value: Any, expected: str) -> None:
    condition = {
        "any_item": {
            "path": "blocks[*]",
            "where": {"path": "encrypted", "not_equals": True, "if_missing": "unsafe"},
        }
    }
    assert tri(condition, value) == expected


def test_any_item_requires_path_and_where() -> None:
    with pytest.raises(RuleLoadError):
        compile_rule({**VALID_RULE, "fail_when": {"any_item": {"path": "blocks[*]"}}}, "broken.yaml")


COMPUTED = Unknown("known only after apply", ref="aws_vpc.main")


@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        # by default a reference to another resource's computed attribute is simply unknown
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"]}, {"a": [COMPUTED]}, "UNKNOWN"),
        # a rule may declare that such a value can never be the literal it looks for
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"], "if_computed": "safe"}, {"a": [COMPUTED]}, "FALSE"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"], "if_computed": "safe"}, {"a": COMPUTED}, "FALSE"),
        (
            {"path": "a", "cidr_contains_any": ["0.0.0.0/0"], "if_computed": "safe"},
            {"a": [COMPUTED, "0.0.0.0/0"]},
            "TRUE",
        ),
        # a value that is unknown for another reason (a variable) stays unknown
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"], "if_computed": "safe"}, {"a": [U]}, "UNKNOWN"),
        ({"path": "a", "cidr_contains_any": ["0.0.0.0/0"], "if_computed": "safe"}, {"a": [COMPUTED, U]}, "UNKNOWN"),
        ({"path": "a", "cidr_covers_any": ["0.0.0.0/0"], "if_computed": "safe"}, {"a": [COMPUTED]}, "FALSE"),
        (
            {"path": "a", "cidr_covers_any": ["0.0.0.0/0"], "if_computed": "safe"},
            {"a": [COMPUTED, U]},
            "UNKNOWN",
        ),
        ({"path": "a", "regex": "x$", "if_computed": "safe"}, {"a": COMPUTED}, "FALSE"),
        ({"path": "a", "regex": "x$", "if_computed": "safe"}, {"a": [COMPUTED, "ax"]}, "TRUE"),
        ({"path": "a", "equals": "x", "if_computed": "safe"}, {"a": COMPUTED}, "FALSE"),
        ({"path": "a", "in": ["x", "y"], "if_computed": "safe"}, {"a": COMPUTED}, "FALSE"),
        ({"path": "a", "contains": "x", "if_computed": "safe"}, {"a": [COMPUTED]}, "FALSE"),
    ],
)
def test_if_computed_safe(condition: dict[str, Any], value: Any, expected: str) -> None:
    assert tri(condition, value) == expected


@pytest.mark.parametrize("operator", ["cidr_contains_any", "cidr_covers_any"])
def test_cidr_operators_take_a_list_of_blocks(operator: str) -> None:
    for operand in ("0.0.0.0/0", 5, ["0.0.0.0/33"], ["10.0.0.0/8", "everywhere"], [None], []):
        with pytest.raises(RuleLoadError, match=f"{operator} takes a list of CIDR blocks"):
            compile_rule({**VALID_RULE, "fail_when": {"path": "a", operator: operand}}, "broken.yaml")


def test_an_incomplete_union_points_at_the_range_that_is_not_known() -> None:
    rule = compile_rule({**VALID_RULE, "fail_when": {"path": "a", "cidr_covers_any": ["0.0.0.0/0"]}}, "rule.yaml")
    resource = Resource(
        id="x",
        address="t.x",
        kind="resource",
        type="t",
        name="x",
        source="terraform",
        location=Location(file="main.tf"),
        attributes={"a": ["0.0.0.0/1", U]},
    )
    (match,) = rule.check(resource, None)
    assert match.status == "unknown" and match.path == "a[1]"


@pytest.mark.parametrize(
    "condition",
    [
        {"path": "a", "not_equals": "x", "if_computed": "safe"},
        {"path": "a", "not_regex": "x", "if_computed": "safe"},
        {"path": "a", "equals": "x", "if_computed": "maybe"},
        {"references": {"via": "policy_arn"}},
        {"references": {"type": "data.aws_iam_policy", "unexpected": 1}},
    ],
)
def test_invalid_computed_and_references_options_are_rejected(condition: dict[str, Any]) -> None:
    with pytest.raises(RuleLoadError):
        compile_rule({**VALID_RULE, "fail_when": condition}, "broken.yaml")

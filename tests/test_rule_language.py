"""The rule language on values that are only partly known, and on rules that could never work.

A condition may say "certainly", "certainly not" or "the files do not tell". The first two are only
allowed when they hold for every value the unknown part could have, and the third only when it
really depends on it. Found in Phase 14.
"""

from __future__ import annotations

import itertools
import re
import time
from pathlib import Path
from typing import Any

import pytest

from configsentry import Config, scan
from configsentry.engine import load_rules_from_dir
from configsentry.models import Location, Match, Resource, Unknown
from configsentry.rules.dsl import RuleLoadError, check_condition, compile_rule
from configsentry.rules.partial import found_in, most_addresses

U = Unknown("test value")
REFERENCE = Unknown("known only after apply", ref="aws_iam_role.r")

RULE: dict[str, Any] = {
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
    "fail_when": {"path": "x", "equals": 1},
}


def text(*parts: str | None, ref: str | None = None) -> Unknown:
    """An interpolated text: its fixed pieces, and None for each gap."""
    return Unknown("interpolated", parts=parts, ref=ref)


def one(*options: Any) -> Unknown:
    """A value that is one of several, nobody knows which."""
    return Unknown("depends on a variable", options=options)


def tri(condition: dict[str, Any], value: Any) -> str:
    return check_condition(condition, value).name


def thing(source: str = "terraform", **attributes: Any) -> Resource:
    return Resource(
        id="aws_thing.x",
        address="aws_thing.x",
        kind="resource",
        type="aws_thing",
        name="x",
        source=source,  # type: ignore[arg-type]
        location=Location(file="main.tf"),
        attributes=attributes,
    )


def matches(rule: dict[str, Any], resource: Resource) -> list[Match]:
    check = compile_rule({**RULE, **rule}, "rule.yaml").check
    assert check is not None
    return list(check(resource, None))


# --------------------------------------------------------------------------- texts with gaps

NAMED = "arn:aws:iam::aws:policy/AdministratorAccess"
ADMIN = {"path": "a", "regex": r"^arn:aws[a-z-]*:iam::aws:policy/AdministratorAccess$"}
WHOLE_SERVICE = {"path": "a", "regex": r"^(?!iam:)[a-z0-9-]+:[*]$", "ignore_case": True}
OLD_TLS = {"path": "a", "regex": r"^ELBSecurityPolicy-(2015-05|2016-08|TLS-1-0-|TLS-1-1-)"}


@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        # what is known rules the text out
        (ADMIN, text("arn:aws:iam::", None, ":policy/app"), "FALSE"),
        (ADMIN, text(None, "/ReadOnlyAccess"), "FALSE"),
        (WHOLE_SERVICE, text("s3:Get", None), "FALSE"),
        (WHOLE_SERVICE, text(None, ":Get", None), "FALSE"),
        (OLD_TLS, text("ELBSecurityPolicy-TLS13-1-2-", None), "FALSE"),
        ({"path": "a", "regex": "^x{3}$"}, text("xx", None, "xx"), "FALSE"),
        ({"path": "a", "regex": r"\d"}, text("a", None, "b"), "UNKNOWN"),
        ({"path": "a", "regex": r"^\D+$"}, text("a1", None), "FALSE"),
        ({"path": "a", "regex": "^[^:]+$"}, text(None, ":", None), "FALSE"),
        # it may be the text that is looked for
        (ADMIN, text("arn:", None, ":iam::aws:policy/AdministratorAccess"), "UNKNOWN"),
        (ADMIN, text("arn:aws:iam::aws:policy/", None), "UNKNOWN"),
        (WHOLE_SERVICE, text("s3:", None), "UNKNOWN"),
        (OLD_TLS, text("ELBSecurityPolicy-", None), "UNKNOWN"),
        # it is, whatever stands in the gap
        ({"path": "a", "regex": "/AdministratorAccess$"}, text("arn:", None, "/AdministratorAccess"), "TRUE"),
        ({"path": "a", "regex": "^public-"}, text("public-", None), "TRUE"),
        ({"path": "a", "regex": "secret", "ignore_case": True}, text(None, "My-SECRET-x", None), "TRUE"),
        ({"path": "a", "regex": "^b"}, text("a", None, "b"), "FALSE"),
        ({"path": "a", "regex": "b$"}, text("b", None, "a"), "FALSE"),
        # a match next to a gap that a word boundary or a look-ahead decides is not certain
        ({"path": "a", "regex": r"\bopen\b"}, text("open", None), "UNKNOWN"),
        ({"path": "a", "regex": r"open(?!-ish)"}, text("open", None), "UNKNOWN"),
        # negated, and inside a list
        ({"path": "a", "not_regex": "^IMMUTABLE"}, text("MUTABLE", None), "TRUE"),
        ({"path": "a", "not_regex": "^IMMUTABLE"}, text("IMMUTABLE", None), "FALSE"),
        (WHOLE_SERVICE, [text("s3:Get", None), text("sqs:", None)], "UNKNOWN"),
        (WHOLE_SERVICE, [text("s3:Get", None), "ec2:*"], "TRUE"),
        (WHOLE_SERVICE, [text("s3:Get", None), "ec2:Describe*"], "FALSE"),
        # equality takes notice of `ignore_case`
        ({"path": "a", "equals": "http", "ignore_case": True}, text("HT", None), "UNKNOWN"),
        ({"path": "a", "equals": "http"}, text("HT", None), "FALSE"),
        ({"path": "a", "not_equals": "http", "ignore_case": True}, text("HT", None), "UNKNOWN"),
        ({"path": "a", "in": ["HTTPS", "TLS"], "ignore_case": True}, text("https", None), "UNKNOWN"),
        ({"path": "a", "contains": "ALL", "ignore_case": True}, [text("al", None)], "UNKNOWN"),
        ({"path": "a", "contains": "ALL"}, [text("al", None)], "FALSE"),
        ({"path": "a", "contains": "needle"}, text("a needle in ", None), "TRUE"),
        ({"path": "a", "contains": "needle"}, text("hay", None), "UNKNOWN"),
    ],
)
def test_what_is_known_of_a_text_is_used(condition: dict[str, Any], value: Any, expected: str) -> None:
    assert tri(condition, {"a": value}) == expected


PATTERNS = [
    "a", "^a", "a$", "^a$", "^a*$", "ab", "a.b", "[^a]b", "^(a|b)*$", "a+b?$", "^b{2,3}$", "(?i)AB", r"\w\W",
    "^(?:ab|b:)+$", r"^[a-z]:\*$", "b(?=a)", "b(?!a)", r"\bab", "^$", "a*?b", "^[ab]{0,2}:", "(a)|(b):", r"\Aa", r"b\Z",
]  # fmt: skip
SHAPES = [
    ("a", None), (None, "a"), ("a", None, "b"), (None, "ab", None), ("b", None, ":"), (None,), ("ab:", None, "*"),
    ("a", None, None), (None, "b", None, "a"), ("aba", None), (None, ":*"), ("", None), ("bbbb", None),
]  # fmt: skip


@pytest.mark.parametrize("pattern", PATTERNS)
def test_certain_answers_about_a_text_with_gaps_hold_for_every_filling(pattern: str) -> None:
    fillings = ["".join(letters) for size in range(4) for letters in itertools.product("ab:*", repeat=size)]
    compiled = re.compile(pattern)
    for parts in SHAPES:
        gaps = parts.count(None)
        tried = fillings if gaps == 1 else fillings[:25]
        found = set()
        for filling in itertools.product(tried, repeat=gaps):
            rest = iter(filling)
            found.add(compiled.search("".join(next(rest) if part is None else part for part in parts)) is not None)
        said = found_in(compiled, parts)
        assert said is None or found == {said}, f"{pattern!r} on {parts}: said {said}, found {found}"


def test_impossible_texts_are_recognised_for_ordinary_patterns() -> None:
    """The check above is happy with "do not know". This one is not."""
    for pattern, parts in (
        ("^a", ("b", None)),
        ("a$", (None, "b")),
        ("^a$", ("ab", None)),
        ("^(a|b)*$", ("a", None, ":")),
        ("^b{2,3}$", ("bbbb", None)),
        ("^[ab]{0,2}:", ("aba", None)),
        (r"\Aa", ("b", None)),
        (r"b\Z", (None, "a")),
        ("(?i)^A", ("b", None)),
        ("^(?:ab|b:)+$", ("aa", None)),
    ):
        assert found_in(re.compile(pattern), parts) is False, pattern


@pytest.mark.parametrize(
    ("pattern", "parts"),
    [
        ("(a*)*b$", ("a" * 3000, None)),
        ("^(a|a)*$", ("a" * 3000, None, "b")),
        ("a{0,1000}b{0,1000}$", (None, "c" * 3000)),
        ("(?:x{0,60000}y){0,60000}", ("x", None)),
        ("^x", ("a" * 1_000_000, None)),
    ],
)
def test_a_pattern_cannot_make_a_text_with_gaps_expensive(pattern: str, parts: tuple[str | None, ...]) -> None:
    started = time.perf_counter()
    found_in(re.compile(pattern), parts)
    assert time.perf_counter() - started < 3


# --------------------------------------------------------------------------- address ranges with gaps

ALONE = {"path": "a", "cidr_contains_any": ["0.0.0.0/0", "::/0"]}
TOGETHER = {"path": "a", "cidr_covers_any": ["0.0.0.0/0", "::/0"]}


@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        (ALONE, text(None, "/32"), "FALSE"),
        (ALONE, text(None, "/0"), "UNKNOWN"),
        (ALONE, text("10.", None, ".0.0/16"), "FALSE"),
        (ALONE, text("10.0.0.0/", None), "FALSE"),
        (ALONE, text("0.0.0.0/", None), "UNKNOWN"),
        (ALONE, text("0.0.0.0/2", None), "FALSE"),
        (ALONE, text("2001:db8::/", None), "FALSE"),
        (ALONE, text("::/", None), "UNKNOWN"),
        (ALONE, text("pl-", None), "FALSE"),
        (ALONE, text(None, ".", None), "UNKNOWN"),
        (ALONE, [text(None, "/32"), U], "UNKNOWN"),
        (ALONE, [text(None, "/32"), "0.0.0.0/0"], "TRUE"),
        # together with what is known
        (TOGETHER, text(None, "/32"), "FALSE"),
        (TOGETHER, ["0.0.0.0/1", text(None, "/32")], "FALSE"),
        (TOGETHER, ["0.0.0.0/1", text(None, "/1")], "UNKNOWN"),
        (TOGETHER, ["0.0.0.0/1", text("128.", None)], "UNKNOWN"),
        (TOGETHER, ["0.0.0.0/1", text("10.", None)], "FALSE"),
        (TOGETHER, ["0.0.0.0/1", "128.0.0.0/2", text(None, "/2")], "UNKNOWN"),
        (TOGETHER, ["0.0.0.0/1", "128.0.0.0/2", text(None, "/3")], "FALSE"),
        (TOGETHER, ["0.0.0.0/1", "128.0.0.0/2", text(None, "/3"), text(None, "/3")], "UNKNOWN"),
        (TOGETHER, ["0.0.0.0/1", U], "UNKNOWN"),
    ],
)
def test_what_is_known_of_an_address_range_is_used(condition: dict[str, Any], value: Any, expected: str) -> None:
    assert tri(condition, {"a": value}) == expected


def test_the_largest_range_a_text_can_be() -> None:
    assert most_addresses((None, "/24"), 32) == 256
    assert most_addresses((None, "/24"), 128) == 2**104, "the text does not say which kind of address it is"
    assert most_addresses((None, ".0/24"), 128) == 0, "it is an IPv4 range"
    assert most_addresses(("fd00:", None), 32) == 0
    assert most_addresses((None, "/99"), 32) == 0


# --------------------------------------------------------------------------- ports

SSH = {"port_range_overlaps": {"from": "f", "to": "t", "protocol": "p", "ports": [22]}}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"f": 443, "t": U, "p": "tcp"}, "FALSE"),
        ({"f": U, "t": 21, "p": "tcp"}, "FALSE"),
        ({"f": 20, "t": U, "p": "tcp"}, "UNKNOWN"),
        ({"f": U, "t": 1024, "p": "tcp"}, "UNKNOWN"),
        # an unknown protocol matters for the port, or when it can be "all" (then no port is given, or 0)
        ({"f": 443, "t": 443, "p": U}, "FALSE"),
        ({"f": 0, "t": 0, "p": U}, "UNKNOWN"),
        ({"p": U}, "UNKNOWN"),
        ({"f": 22, "t": 22, "p": U}, "UNKNOWN"),
        # one of several
        ({"f": one(80, 443), "t": one(80, 443), "p": "tcp"}, "FALSE"),
        ({"f": one(22, 443), "t": one(22, 443), "p": "tcp"}, "UNKNOWN"),
        ({"f": one(20, 22), "t": one(22, 25), "p": "tcp"}, "TRUE"),
        ({"f": one(0, 443), "t": one(80, 443), "p": "tcp"}, "UNKNOWN"),
        ({"f": 22, "t": 22, "p": one("tcp", "udp")}, "TRUE"),
        ({"f": 22, "t": 22, "p": one("tcp", "icmp")}, "UNKNOWN"),
    ],
)
def test_what_is_known_of_a_port_range_is_used(value: Any, expected: str) -> None:
    assert tri(SSH, value) == expected


@pytest.mark.parametrize(
    ("protocols", "protocol", "expected"),
    [
        ("tcp", "tcp", "TRUE"),
        ([6], "tcp", "TRUE"),
        (["6"], "TCP", "TRUE"),
        (["UDP"], "17", "TRUE"),
        (17, "tcp", "FALSE"),
    ],
)
def test_protocols_may_be_written_in_every_way(protocols: Any, protocol: str, expected: str) -> None:
    condition = {"port_range_overlaps": {**SSH["port_range_overlaps"], "protocols": protocols}}
    assert tri(condition, {"f": 22, "t": 22, "p": protocol}) == expected


def test_ports_may_be_read_from_the_resource_itself() -> None:
    ports = {"from": "$.first", "to": "$.last", "protocol": "protocol", "ports": [22]}
    rule = {"for_each": "rules[*]", "fail_when": {"port_range_overlaps": ports}}
    found = matches(rule, thing(first=22, last=22, rules=[{"protocol": "tcp"}, {"protocol": "icmp"}]))
    assert [(match.status, match.path) for match in found] == [("fail", "first")]


# --------------------------------------------------------------------------- one of several values


@pytest.mark.parametrize(
    ("condition", "value", "expected"),
    [
        ({"path": "a", "equals": True}, one(True, "true"), "TRUE"),
        ({"path": "a", "equals": True}, one(True, False), "UNKNOWN"),
        ({"path": "a", "equals": True}, one(False, None), "FALSE"),
        ({"path": "a", "not_equals": True, "if_missing": "unsafe"}, one(False, None), "TRUE"),
        ({"path": "a", "not_equals": True, "if_missing": "unsafe"}, one(True, None), "UNKNOWN"),
        ({"path": "a", "in": ["x", "y"]}, one("x", "y"), "TRUE"),
        ({"path": "a", "in": ["x", "y"]}, one("x", "z"), "UNKNOWN"),
        ({"path": "a", "lt": 7}, one(1, 3), "TRUE"),
        ({"path": "a", "lt": 7}, one(7, 30), "FALSE"),
        ({"path": "a", "lt": 7}, one(1, 30), "UNKNOWN"),
        ({"path": "a", "regex": "^public"}, one("public-read", "public-read-write"), "TRUE"),
        ({"path": "a", "regex": "^public"}, one("private", "log-delivery-write"), "FALSE"),
        (ALONE, one(["0.0.0.0/0"], ["::/0"]), "TRUE"),
        (ALONE, one(["10.0.0.0/8"], []), "FALSE"),
        (ALONE, [one("0.0.0.0/0", "10.0.0.0/8")], "UNKNOWN"),
        (TOGETHER, one(["0.0.0.0/1", "128.0.0.0/1"], ["0.0.0.0/0"]), "TRUE"),
        (TOGETHER, ["0.0.0.0/1", one("128.0.0.0/1", "10.0.0.0/8")], "UNKNOWN"),
        (TOGETHER, ["0.0.0.0/1", one("10.0.0.0/8", "10.0.0.0/9")], "FALSE"),
        ({"path": "a", "contains": "*"}, one(["*"], ["s3:*", "*"]), "TRUE"),
        ({"path": "a", "contains": "*"}, one(["s3:*"], ["*"]), "UNKNOWN"),
        ({"path": "a", "missing": True}, one(None, None), "TRUE"),
        ({"path": "a", "missing": True}, one(None, "key"), "UNKNOWN"),
        ({"path": "a", "exists": True}, one("one", "two"), "TRUE"),
        ({"path": "a", "exists": True}, one("one", REFERENCE), "TRUE"),
        ({"path": "a", "missing": True}, one("one", U), "FALSE"),
        ({"path": "a", "equals": "x", "if_computed": "safe"}, one("y", REFERENCE), "FALSE"),
        ({"path": "a", "equals": "x", "if_computed": "safe"}, one("x", REFERENCE), "UNKNOWN"),
    ],
)
def test_a_value_that_is_one_of_several(condition: dict[str, Any], value: Any, expected: str) -> None:
    assert tri(condition, {"a": value}) == expected


# --------------------------------------------------------------------------- references


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (REFERENCE, "FALSE"),
        (
            Unknown("depends on a value", parts=("arn:", None, ":iam::aws:policy/AdministratorAccess"), ref="x"),
            "UNKNOWN",
        ),
        (Unknown("depends on an unknown value", parts=("arn:aws:iam::", None, ":policy/own"), ref="x"), "FALSE"),
        (Unknown("depends on an unknown value", parts=(None, "x"), ref="x"), "FALSE"),
    ],
)  # fmt: skip
def test_only_the_bare_reference_is_computed(value: Unknown, expected: str) -> None:
    """`"arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"` was taken for one."""
    assert tri({**ADMIN, "if_computed": "safe"}, {"a": value}) == expected
    assert tri({**ADMIN, "if_computed": "safe"}, {"a": [value]}) == expected


# --------------------------------------------------------------------------- truth values and empty values


@pytest.mark.parametrize(("written", "expected"), [("1", "TRUE"), ("0", "FALSE"), (1, "FALSE"), ("2", "FALSE")])
def test_the_texts_1_and_0_are_truth_values(written: Any, expected: str) -> None:
    """Terraform converts them; the numbers it refuses."""
    assert tri({"path": "a", "equals": True}, {"a": written}) == expected


EMPTY: tuple[Any, ...] = ("", [])


@pytest.mark.parametrize("empty", EMPTY)
def test_an_empty_terraform_value_is_not_set(empty: Any) -> None:
    """The provider makes no difference, and a plan does not either (D-094)."""
    for condition in (
        {"path": "a", "missing": True},
        {"not": {"path": "a", "exists": True}},
        {"path": "a", "not_equals": True, "if_missing": "unsafe"},
        {"path": "a", "lt": 7, "if_missing": "unsafe"},
    ):
        (match,) = matches({"fail_when": condition}, thing(a=empty))
        assert match.status == "fail" and match.evidence == "a is not set"
    assert not matches({"fail_when": {"path": "a", "exists": True}}, thing(a=empty))
    assert matches({"fail_when": {"path": "a", "exists": True}}, thing(a=[{}])), "a block without arguments is a block"
    assert matches({"fail_when": {"path": "a", "equals": ""}}, thing(a="")), "a rule may still ask for it"


def test_an_empty_kubernetes_value_is_a_value() -> None:
    rule = {"source": "kubernetes", "resource_types": ["Thing"], "fail_when": {"path": "a", "exists": True}}
    resource = thing(source="kubernetes", a="").model_copy(update={"type": "Thing"})
    assert matches(rule, resource)


# --------------------------------------------------------------------------- what is worth a question


def test_a_group_of_unknown_parts_beside_a_known_one_is_a_question() -> None:
    """The flat form gave "needs review", the nested one nothing."""
    known, one_unknown, other = ({"path": name, "equals": 1} for name in ("k", "u", "v"))
    value = {"k": 1, "u": U, "v": U}
    for condition in (
        {"all": [known, one_unknown, other]},
        {"all": [known, {"all": [one_unknown, other]}]},
        {"all": [{"all": [one_unknown, other]}, known]},
        {"any": [{"all": [known, one_unknown]}, {"all": [one_unknown, other]}]},
    ):
        assert [match.status for match in matches({"fail_when": condition}, thing(**value))] == ["unknown"], condition
    for nothing_known in ({"all": [one_unknown, other]}, {"all": [{"all": [one_unknown, other]}, one_unknown]}):
        assert not matches({"fail_when": nothing_known}, thing(**value)), nothing_known


def test_an_exemption_that_is_not_known_is_what_the_question_shows() -> None:
    """It showed the value that was known, `storage_encrypted = false` (D-022)."""
    rule = {
        "fail_when": {"path": "encrypted", "equals": False},
        "unless": {"path": "mode", "equals": "serverless"},
    }
    (match,) = matches(rule, thing(encrypted=False, mode=Unknown("variable 'mode' has no default value")))
    assert match.status == "unknown" and match.path == "mode"
    assert match.evidence == "mode = (not known statically: variable 'mode' has no default value)"


# --------------------------------------------------------------------------- one finding for each value


def test_each_reports_every_value_that_matches() -> None:
    """With one finding for the whole list, a second dangerous value was "already recorded" in a baseline."""
    rule = {
        "for_each": "groups[*]",
        "fail_when": {"path": "open[*].port", "gt": 0},
        "each": True,
        "message": "port {value}",
    }
    resource = thing(groups=[{"open": [{"port": 80}, {"port": 0}, {"port": 443}]}, {"open": [{"port": 22}]}])
    found = matches(rule, resource)
    assert [(match.path, match.message) for match in found] == [
        ("groups[0].open[0].port", "port 80"),
        ("groups[0].open[2].port", "port 443"),
        ("groups[1].open[0].port", "port 22"),
    ]
    assert len({match.key for match in found}) == 3
    assert [match.message for match in matches({**rule, "each": False}, resource)] == ["port 80", "port 22"]


def test_each_looks_at_every_part_of_any() -> None:
    rule = {
        "fail_when": {"any": [{"path": "one.mode", "equals": "open"}, {"path": "more[*].mode", "equals": "open"}]},
        "each": True,
    }
    found = matches(rule, thing(one={"mode": "open"}, more=[{"mode": "open"}, {"mode": "shut"}, {"mode": "open"}]))
    assert [match.path for match in found] == ["one.mode", "more[0].mode", "more[2].mode"]


def test_each_and_a_value_that_is_not_known_is_one_question() -> None:
    rule = {"fail_when": {"path": "open[*].port", "gt": 0}, "each": True}
    assert [match.status for match in matches(rule, thing(open=[{"port": U}, {"port": U}]))] == ["unknown"]
    found = matches(rule, thing(open=[{"port": U}, {"port": 80}]))
    assert [(match.status, match.path) for match in found] == [("fail", "open[1].port")]


# --------------------------------------------------------------------------- paths


def test_any_item_goes_through_a_list_without_being_told() -> None:
    """Without `[*]` the whole list was one element, and nothing in it was looked at on its own."""
    where = {"path": "encrypted", "not_equals": True, "if_missing": "unsafe"}
    for path in ("disk", "disk[*]"):
        (match,) = matches(
            {"fail_when": {"any_item": {"path": path, "where": where}}}, thing(disk=[{"encrypted": True}, {}])
        )
        assert match.path == "disk[1]"
        assert not matches(
            {"fail_when": {"any_item": {"path": path, "where": where}}}, thing(disk=[{"encrypted": True}])
        )


@pytest.mark.parametrize(
    "via", ["launch_template.id", "launch_template[0].id", "launch_template[*].id", "launch_template"]
)
def test_a_reference_is_found_whatever_its_index(via: str, tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_launch_template" "t" {}\n'
        'resource "aws_instance" "i" {\n  launch_template {\n    id = aws_launch_template.t.id\n  }\n}\n',
        encoding="utf-8",
    )
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yaml").write_text(
        "id: CS-TST-001\ntitle: t\nseverity: LOW\ncategory: Encryption\nsource: terraform\n"
        "resource_types: [aws_instance]\ndescription: d\nrationale: r\n"
        "remediation: m\nfix_snippet: f\nreferences: [r]\n"
        f"fail_when: {{references: {{type: aws_launch_template, via: '{via}'}}}}\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, Config(rules_dir=str(rules)))
    assert [f.rule_id for f in result.findings if f.rule_id == "CS-TST-001"] == ["CS-TST-001"]


# --------------------------------------------------------------------------- evidence


@pytest.mark.parametrize(
    ("condition", "evidence"),
    [
        (
            {"not": {"any": [{"path": "a", "equals": 9}, {"path": "z", "exists": True}]}},
            "a is not set to 9; z is not set",
        ),
        (
            {"not": {"all": [{"path": "a", "equals": 9}, {"path": "a", "equals": 8}]}},
            "a is not set to 9 or a is not set to 8",
        ),
        ({"not": {"path": "a", "gt": 5}}, "a is not greater than 5"),
        ({"not": {"path": "a", "gte": 5}}, "a is not at least 5"),
        ({"not": {"path": "a", "lt": 1}}, "a is not less than 1"),
        ({"not": {"path": "a", "lte": 0}}, "a is not at most 0"),
        ({"not": {"path": "a", "missing": True}}, "a is set"),
        ({"not": {"path": "z", "exists": True}}, "z is not set"),
        ({"not": {"path": "a", "exists": False}}, "a is set"),
        ({"not": {"path": "a", "not_equals": 1}}, "a is set to 1"),
        ({"not": {"path": "a", "not_in": [1, 2]}}, "a is one of 1, 2"),
        ({"not": {"path": "s", "not_regex": "t"}}, "s has the form that is looked for"),
        ({"not": {"path": "c", "cidr_contains_any": ["0.0.0.0/0"]}}, "c does not contain 0.0.0.0/0"),
        ({"not": {"path": "c", "cidr_covers_any": ["0.0.0.0/0"]}}, "c does not cover 0.0.0.0/0"),
        ({"not": {"any_resource": {"type": "aws_other"}}}, "there is no aws_other in the configuration"),
        ({"not": {"references": {"type": "aws_other"}}}, "this resource refers to no aws_other"),
        ({"not": {"related": {"type": "aws_other"}}}, "no aws_other refers to this resource"),
        (
            {"not": {"any_item": {"path": "l[*]", "where": {"path": "x", "equals": 1}}}},
            "no element of l meets the condition",
        ),
        ({"not": {"not": {"path": "a", "equals": 1}}}, "a is set to 1"),
        (
            {"not": {"port_range_overlaps": {"from": "a", "to": "a", "ports": [22]}}},
            "the port range does not include 22",
        ),
    ],
)  # fmt: skip
def test_every_finding_carries_evidence(condition: dict[str, Any], evidence: str) -> None:
    (match,) = matches({"fail_when": condition}, thing(a=1, s="text", c=["10.0.0.0/8"], l=[{"x": 2}]))
    assert match.status == "fail" and match.evidence == evidence


def test_a_relation_that_holds_is_evidence(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_vpc" "v" {}\nresource "aws_flow_log" "f" {\n  vpc_id = aws_vpc.v.id\n}\n', encoding="utf-8"
    )
    rules = tmp_path / "rules"
    rules.mkdir()
    head = "title: t\nseverity: LOW\ncategory: Encryption\nsource: terraform\ndescription: d\nrationale: r\nremediation: m\nfix_snippet: f\nreferences: [r]\n"  # noqa: E501
    (rules / "r.yaml").write_text(
        "---\n".join(
            f"id: CS-TST-00{number}\n{head}resource_types: [{kind}]\nfail_when: {condition}\n"
            for number, (kind, condition) in enumerate(
                (
                    ("aws_vpc", "{related: {type: aws_flow_log}}"),
                    ("aws_flow_log", "{references: {type: aws_vpc}}"),
                    ("aws_vpc", "{any_resource: {type: aws_flow_log}}"),
                ),
                start=1,
            )
        ),
        encoding="utf-8",
    )
    found = {f.rule_id: f.evidence for f in scan(tmp_path, Config(rules_dir=str(rules))).findings if "TST" in f.rule_id}
    assert found == {
        "CS-TST-001": "aws_flow_log.f refers to this resource",
        "CS-TST-002": "this resource refers to aws_vpc.v",
        "CS-TST-003": "aws_flow_log.f is in the configuration",
    }


def test_a_match_in_a_text_with_gaps_is_shown_with_the_gaps() -> None:
    (match,) = matches(
        {"fail_when": {"path": "arn", "regex": "/AdministratorAccess$"}, "message": "{value}"},
        thing(arn=text("arn:", None, ":iam::aws:policy/AdministratorAccess")),
    )
    assert match.status == "fail"
    assert match.message == "arn:${...}:iam::aws:policy/AdministratorAccess"
    assert match.evidence == 'arn = "arn:${...}:iam::aws:policy/AdministratorAccess"'


# --------------------------------------------------------------------------- rules that could never work

PORTS = {"from": "f", "to": "t", "ports": [22]}
IMPOSSIBLE: dict[str, tuple[dict[str, Any], str]] = {
    "equals with a list": ({"fail_when": {"path": "a", "equals": ["x", "y"]}}, "takes one value"),
    "not_equals with a list": ({"fail_when": {"path": "a", "not_equals": ["x", "y"]}}, "takes one value"),
    "equals with nothing": ({"fail_when": {"path": "a", "equals": None}}, "takes one value"),
    "equals with a mapping": ({"fail_when": {"path": "a", "equals": {"b": 1}}}, "takes one value"),
    "contains with a list": ({"fail_when": {"path": "a", "contains": ["x"]}}, "takes one value"),
    "contains with nothing": ({"fail_when": {"path": "a", "contains": None}}, "takes one value"),
    "a list with nothing in it": ({"fail_when": {"path": "a", "in": ["x", None]}}, "in takes a non-empty list"),
    "a list in a list": ({"fail_when": {"path": "a", "not_in": [["x"]]}}, "not_in takes a non-empty list"),
    "an empty pattern": ({"fail_when": {"path": "a", "regex": ""}}, "regex takes"),
    "no ranges": ({"fail_when": {"path": "a", "cidr_contains_any": []}}, "takes a list of CIDR blocks"),
    "ignore_case as a text": (
        {"fail_when": {"path": "a", "equals": "x", "ignore_case": "false"}},
        "ignore_case must be true or false",
    ),
    "ignore_case for a number": (
        {"fail_when": {"path": "a", "gt": 1, "ignore_case": True}}, "ignore_case has no effect",
    ),
    "if_missing for exists": (
        {"fail_when": {"path": "a", "exists": True, "if_missing": "unsafe"}},
        "if_missing has no effect",
    ),
    "quantifier for missing": (
        {"fail_when": {"path": "a", "missing": True, "quantifier": "all"}},
        "quantifier has no effect",
    ),
    "the path $": ({"fail_when": {"path": "$", "equals": 1}}, "path"),
    "a path with a blank in front": ({"fail_when": {"path": " a", "equals": 1}}, "path"),
    "a path with a blank behind": ({"fail_when": {"path": "a.b ", "equals": 1}}, "path"),
    "an unknown protocol": ({"fail_when": {"port_range_overlaps": {**PORTS, "protocols": ["tpc"]}}}, "protocols"),
    "a protocol without ports": ({"fail_when": {"port_range_overlaps": {**PORTS, "protocols": ["icmp"]}}}, "protocols"),
    "no protocol": ({"fail_when": {"port_range_overlaps": {**PORTS, "protocols": []}}}, "protocols"),
    "true as a port": ({"fail_when": {"port_range_overlaps": {**PORTS, "ports": [True]}}}, "port numbers"),
    "a port that does not exist": ({"fail_when": {"port_range_overlaps": {**PORTS, "ports": [70000]}}}, "port numbers"),
    "a placeholder that does not exist": ({"message": "{resource} has {vlaue}"}, "vlaue"),
    "an argument the selector does not know": (
        {"source": "kubernetes", "resource_types": ["Pod"], "for_each": "@containers(container)"},
        "container",
    ),
    "a selector without arguments": ({"for_each": "@sg_ingress(ingress)"}, "takes no arguments"),
    "a selector of the other kind": ({"for_each": "@containers"}, "kubernetes"),
    "a kind in a Terraform rule": ({"resource_types": ["Deployment"]}, "Deployment"),
    "an alias of the other kind": ({"resource_types": ["@workloads"]}, "@workloads"),
    "a Terraform type in a Kubernetes rule": (
        {"source": "kubernetes", "resource_types": ["aws_instance"]}, "aws_instance",
    ),
    "each as a text": ({"each": "yes"}, "each"),
}  # fmt: skip


@pytest.mark.parametrize("name", IMPOSSIBLE)
def test_a_rule_that_could_never_work_is_refused(name: str) -> None:
    """Each of these was accepted, and then never fired or did something else than it says."""
    change, said = IMPOSSIBLE[name]
    with pytest.raises(RuleLoadError) as error:
        compile_rule({**RULE, **change}, "mine.yaml")
    assert str(error.value).startswith("mine.yaml") and said in str(error.value)


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("id: CS-TST-001\ntitle: a\nid: CS-TST-002\n", ('line 3', 'duplicate key "id"')),
        ("id: CS-TST-001\n\ttitle: a\n", ("line 2",)),
        ("id: CS-TST-001\ntitle: [a\nseverity: LOW\n", ("line 3",)),
    ],
)  # fmt: skip
def test_broken_yaml_in_a_rule_file_is_said_with_line_and_reason(tmp_path: Path, text: str, said: tuple[str]) -> None:
    (tmp_path / "r.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(RuleLoadError) as error:
        load_rules_from_dir(tmp_path)
    message = str(error.value)
    assert message.startswith("r.yaml: not valid YAML") and all(part in message for part in said), message
    assert "\n" not in message


def test_rule_files_in_a_subfolder_are_named(tmp_path: Path) -> None:
    """They were passed over without a word, and the scan passed."""
    project, rules = tmp_path / "project", tmp_path / "rules"
    (rules / "team").mkdir(parents=True)
    project.mkdir()
    (project / "main.tf").write_text('variable "a" {}\n', encoding="utf-8")
    lines = [f"{key}: {value}" for key, value in RULE.items() if key not in {"id", "fail_when"}]
    text = "\n".join([*lines, "fail_when: {path: x, equals: 1}"])
    (rules / "one.yaml").write_text(f"id: CS-TST-001\n{text}\n", encoding="utf-8")
    (rules / "team" / "two.yml").write_text(f"id: CS-TST-002\n{text}\n", encoding="utf-8")
    result = scan(project, Config(rules_dir=str(rules)))
    said = [notice.message for notice in result.notices if "rules folder" in notice.message]
    assert len(said) == 1 and "team" in said[0]

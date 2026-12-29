"""Inline suppressions, config ignores and the baseline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from configsentry.config import Config, ConfigError, IgnoreEntry
from configsentry.models import Finding, ScanResult
from configsentry.scanner import scan
from configsentry.suppress import (
    apply_baseline,
    create_baseline,
    load_baseline,
    parse_directives,
    write_baseline,
)
from helpers import FIXTURES
from planfile import change, plan

BUCKET = """\
resource "aws_s3_bucket" "site" {{
  bucket = "cs-suppress-site"
  {acl_line}
}}
"""
POD = """\
{above}apiVersion: v1
kind: Pod
metadata:
  name: agent
  namespace: tools{annotations}
spec:
  containers:
    - name: agent
      image: registry.example.com/agent:5.2.0
      securityContext:
        privileged: true{trailing}
"""


def _scan_text(tmp_path: Path, name: str, text: str, config: Config | None = None, target: str = "") -> ScanResult:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return scan(tmp_path / target, config or Config(), strict=True)


def _of(result: ScanResult, rule_id: str) -> list[Finding]:
    return [f for f in result.findings if f.rule_id == rule_id]


# --------------------------------------------------------------------------- directive parsing


def test_parse_directive_with_reason_and_expiry() -> None:
    line = 'acl = "public-read" # configsentry:ignore CS-AWS-001 reason="public website" expires=2027-06-30'
    (directive,) = parse_directives([line])
    assert directive.rules == ("CS-AWS-001",)
    assert directive.reason == "public website"
    assert directive.expires is not None and directive.expires.isoformat() == "2027-06-30"
    assert directive.line == 1 and directive.trailing is True


def test_parse_directive_with_several_rules_and_slash_comments() -> None:
    lines = ["// configsentry:ignore CS-AWS-004, CS-AWS-005 reason='scratch bucket'", 'resource "aws_s3_bucket" "x" {']
    (directive,) = parse_directives(lines)
    assert directive.rules == ("CS-AWS-004", "CS-AWS-005")
    assert directive.reason == "scratch bucket"
    assert directive.trailing is False and directive.target_line == 2


def test_directive_without_a_comment_marker_is_not_a_directive() -> None:
    assert parse_directives(['description = "configsentry:ignore CS-AWS-001 reason=x"']) == []


# --------------------------------------------------------------------------- Terraform


def test_trailing_comment_suppresses_only_that_rule_on_that_line(tmp_path: Path) -> None:
    acl = 'acl    = "public-read" # configsentry:ignore CS-AWS-001 reason="public website" expires=2099-01-01'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    (finding,) = _of(result, "CS-AWS-001")
    assert finding.suppressed and finding.suppression_reason == "public website"
    assert not finding.active
    others = [f for f in result.findings if f.rule_id != "CS-AWS-001" and f.resource == "aws_s3_bucket.site"]
    assert others and not any(f.suppressed for f in others)
    assert finding in result.suppressed_findings and finding not in result.active_findings


def test_comment_on_the_line_above_suppresses_the_next_code_line(tmp_path: Path) -> None:
    acl = '# configsentry:ignore CS-AWS-001 reason="public website"\n  acl = "public-read"'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [True]


def test_comment_above_the_resource_suppresses_the_rules_for_the_whole_resource(tmp_path: Path) -> None:
    text = '# configsentry:ignore CS-AWS-004, CS-AWS-005 reason="scratch bucket"\n' + BUCKET.format(acl_line="")
    result = _scan_text(tmp_path, "main.tf", text)
    assert [f.suppressed for f in _of(result, "CS-AWS-004")] == [True]
    assert [f.suppressed for f in _of(result, "CS-AWS-005")] == [True]
    assert [f.suppressed for f in _of(result, "CS-AWS-006")] == [False]


def test_suppression_without_a_reason_is_ignored_and_explained(tmp_path: Path) -> None:
    acl = 'acl = "public-read" # configsentry:ignore CS-AWS-001'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    (finding,) = _of(result, "CS-AWS-001")
    assert not finding.suppressed
    assert any("reason" in note for note in finding.notes)
    assert any(n.kind == "warning" and "reason" in n.message and n.line == 3 for n in result.notices)


def test_expired_suppression_turns_back_into_a_finding_with_a_note(tmp_path: Path) -> None:
    acl = 'acl = "public-read" # configsentry:ignore CS-AWS-001 reason="temporary" expires=2020-01-01'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    (finding,) = _of(result, "CS-AWS-001")
    assert not finding.suppressed and finding.active
    assert any("expired on 2020-01-01" in note for note in finding.notes)


def test_directive_for_another_rule_or_another_line_does_nothing(tmp_path: Path) -> None:
    acl = 'acl = "public-read" # configsentry:ignore CS-AWS-010 reason="wrong rule"'
    result = _scan_text(
        tmp_path, "main.tf", BUCKET.format(acl_line=acl) + '\n# configsentry:ignore CS-AWS-001 reason="too late"\n'
    )
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [False]


def test_invalid_expiry_date_is_reported_and_does_not_suppress(tmp_path: Path) -> None:
    acl = 'acl = "public-read" # configsentry:ignore CS-AWS-001 reason="x" expires=someday'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [False]
    assert any(n.kind == "warning" and "expires" in n.message for n in result.notices)


# --------------------------------------------------------------------------- Kubernetes


def test_yaml_trailing_comment(tmp_path: Path) -> None:
    text = POD.format(above="", annotations="", trailing=' # configsentry:ignore CS-K8S-001 reason="node agent"')
    result = _scan_text(tmp_path, "pod.yaml", text)
    (finding,) = _of(result, "CS-K8S-001")
    assert finding.suppressed and finding.suppression_reason == "node agent"
    assert not any(f.suppressed for f in result.findings if f.rule_id != "CS-K8S-001")


def test_yaml_comment_above_the_document_covers_the_whole_resource(tmp_path: Path) -> None:
    above = '# configsentry:ignore CS-K8S-001, CS-K8S-004 reason="node agent" expires=2099-12-31\n'
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above=above, annotations="", trailing=""))
    assert [f.suppressed for f in _of(result, "CS-K8S-001")] == [True]
    assert [f.suppressed for f in _of(result, "CS-K8S-004")] == [True]
    assert [f.suppressed for f in _of(result, "CS-K8S-013")] == [False]


def test_annotation_suppresses_listed_rules_for_the_resource(tmp_path: Path) -> None:
    annotations = (
        "\n  annotations:\n"
        '    configsentry.io/ignore: "CS-K8S-001: node agent needs it; CS-K8S-013: writes its state expires=2099-12-31"'
    )
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above="", annotations=annotations, trailing=""))
    (privileged,) = _of(result, "CS-K8S-001")
    assert privileged.suppressed and privileged.suppression_reason == "node agent needs it"
    (read_only,) = _of(result, "CS-K8S-013")
    assert read_only.suppressed and read_only.suppression_reason == "writes its state"
    assert [f.suppressed for f in _of(result, "CS-K8S-004")] == [False]


def test_annotation_without_reason_or_expired_does_not_suppress(tmp_path: Path) -> None:
    annotations = (
        '\n  annotations:\n    configsentry.io/ignore: "CS-K8S-001; CS-K8S-013: old exception expires=2021-03-01"'
    )
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above="", annotations=annotations, trailing=""))
    (privileged,) = _of(result, "CS-K8S-001")
    assert not privileged.suppressed and any("reason" in note for note in privileged.notes)
    (read_only,) = _of(result, "CS-K8S-013")
    assert not read_only.suppressed and any("expired on 2021-03-01" in note for note in read_only.notes)


# --------------------------------------------------------------------------- config ignores


def test_config_ignore_by_rule_and_resource_glob(tmp_path: Path) -> None:
    config = Config(ignore=[IgnoreEntry(rule="CS-AWS-001", resource="aws_s3_bucket.s*", reason="accepted by security")])
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line='acl = "public-read"'), config)
    (finding,) = _of(result, "CS-AWS-001")
    assert finding.suppressed and finding.suppression_reason == "accepted by security"


def test_config_ignore_by_path_glob_and_expiry(tmp_path: Path) -> None:
    text = BUCKET.format(acl_line='acl = "public-read"')
    by_path = Config(ignore=[IgnoreEntry(rule="CS-AWS-001", path="*.tf", reason="legacy")])
    assert [f.suppressed for f in _of(_scan_text(tmp_path, "main.tf", text, by_path), "CS-AWS-001")] == [True]
    other_path = Config(ignore=[IgnoreEntry(rule="CS-AWS-001", path="modules/*", reason="legacy")])
    assert [f.suppressed for f in _of(_scan_text(tmp_path, "main.tf", text, other_path), "CS-AWS-001")] == [False]
    expired = Config(ignore=[IgnoreEntry(rule="CS-AWS-001", reason="legacy", expires="2020-01-01")])  # type: ignore[arg-type]
    (finding,) = _of(_scan_text(tmp_path, "main.tf", text, expired), "CS-AWS-001")
    assert not finding.suppressed and any("expired on 2020-01-01" in note for note in finding.notes)


# --------------------------------------------------------------------------- interplay with risk

EXPOSED = FIXTURES / "risk" / "k8s_exposed"


def test_suppressed_finding_does_not_feed_score_or_combined_risk() -> None:
    plain = scan(EXPOSED, Config(), strict=True)
    ignore = IgnoreEntry(rule="CS-K8S-001", resource="Deployment/shop/web", reason="accepted")
    suppressed = scan(EXPOSED, Config(ignore=[ignore]), strict=True)
    assert _of(plain, "CS-RISK-001") and not _of(suppressed, "CS-RISK-001")
    before = next(r.score for r in plain.risks if r.resource == "Deployment/shop/web")
    after = next(r.score for r in suppressed.risks if r.resource == "Deployment/shop/web")
    assert after < before
    exposure = next(r.exposure for r in suppressed.risks if r.resource == "Deployment/shop/web")
    assert exposure == "internet"  # exposure is a fact; it does not change when a finding is accepted


def test_combined_finding_can_be_suppressed_itself() -> None:
    ignore = IgnoreEntry(rule="CS-RISK-001", resource="Deployment/shop/web", reason="compensating control")
    result = scan(EXPOSED, Config(ignore=[ignore]), strict=True)
    (combined,) = _of(result, "CS-RISK-001")
    assert combined.suppressed and combined.suppression_reason == "compensating control"
    assert [f.suppressed for f in _of(result, "CS-K8S-001") if f.resource == "Deployment/shop/web"] == [False]


# --------------------------------------------------------------------------- baseline

TWO_BUCKETS = BUCKET.format(acl_line='acl = "public-read"')
NEW_PROBLEM = '\nresource "aws_db_instance" "new" {\n  identifier          = "new"\n  publicly_accessible = true\n}\n'


def test_baseline_file_lists_fingerprints_without_line_numbers(tmp_path: Path) -> None:
    result = _scan_text(tmp_path, "main.tf", TWO_BUCKETS)
    baseline = create_baseline(result)
    assert baseline["version"] == 1 and baseline["tool"] == "configsentry"
    assert len(baseline["findings"]) == len([f for f in result.findings if not f.suppressed])
    entry = baseline["findings"][0]
    assert set(entry) == {"fingerprint", "rule_id", "resource", "file"}
    assert "line" not in json.dumps(baseline)
    assert [e["fingerprint"] for e in baseline["findings"]] == sorted(e["fingerprint"] for e in baseline["findings"])


def test_with_a_baseline_only_new_findings_are_active(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    first = _scan_text(project, "main.tf", TWO_BUCKETS)
    baseline_path = tmp_path / "baseline.json"
    write_baseline(baseline_path, first)
    assert set(load_baseline(baseline_path)) == {f.fingerprint for f in first.findings}

    same = _scan_text(project, "main.tf", TWO_BUCKETS, Config(baseline=str(baseline_path)))
    assert same.findings and all(f.baselined for f in same.findings)
    assert not same.active_findings and not same.needs_review

    grown = _scan_text(project, "main.tf", TWO_BUCKETS + NEW_PROBLEM, Config(baseline=str(baseline_path)))
    assert {f.resource for f in grown.active_findings} == {"aws_db_instance.new"}
    assert all(f.baselined for f in grown.findings if f.resource == "aws_s3_bucket.site")


def test_baseline_survives_moved_lines(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    first = _scan_text(project, "main.tf", TWO_BUCKETS)
    baseline_path = tmp_path / "baseline.json"
    write_baseline(baseline_path, first)
    moved = _scan_text(project, "main.tf", "# header\n\n\n\n" + TWO_BUCKETS, Config(baseline=str(baseline_path)))
    assert [f.location.start_line for f in moved.findings] != [f.location.start_line for f in first.findings]
    assert all(f.baselined for f in moved.findings)


def test_relative_baseline_path_is_resolved_against_the_scan_root(tmp_path: Path) -> None:
    first = _scan_text(tmp_path, "main.tf", TWO_BUCKETS)
    write_baseline(tmp_path / ".configsentry-baseline.json", first)
    again = scan(tmp_path, Config(baseline=".configsentry-baseline.json"), strict=True)
    assert again.findings and all(f.baselined for f in again.findings)


def test_baselined_findings_still_count_towards_the_risk_score(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    first = _scan_text(project, "main.tf", TWO_BUCKETS)
    baseline_path = tmp_path / "baseline.json"
    write_baseline(baseline_path, first)
    again = _scan_text(project, "main.tf", TWO_BUCKETS, Config(baseline=str(baseline_path)))
    score = {r.resource: r.score for r in again.risks}
    assert score["aws_s3_bucket.site"] == {r.resource: r.score for r in first.risks}["aws_s3_bucket.site"] > 0


def test_suppressed_findings_are_not_written_to_the_baseline(tmp_path: Path) -> None:
    acl = 'acl = "public-read" # configsentry:ignore CS-AWS-001 reason="public website"'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    rules = {entry["rule_id"] for entry in create_baseline(result)["findings"]}
    assert "CS-AWS-001" not in rules and "CS-AWS-003" in rules


@pytest.mark.parametrize("content", ["not json", "[]", '{"version": 99, "findings": []}', '{"version": 1}'])
def test_invalid_baseline_file_is_a_config_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError, match=r"baseline\.json"):
        load_baseline(path)
    (tmp_path / "main.tf").write_text(TWO_BUCKETS, encoding="utf-8")
    with pytest.raises(ConfigError):
        scan(tmp_path, Config(baseline=str(path)))


def test_missing_baseline_file_is_a_config_error(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(TWO_BUCKETS, encoding="utf-8")
    with pytest.raises(ConfigError, match="nope"):
        scan(tmp_path, Config(baseline=str(tmp_path / "nope.json")))


# --------------------------------------------------------------------------- scope of a comment

GROUP = """\
resource "aws_security_group" "edge" {
  name = "edge"
{first_comment}
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
TWO_CONTAINERS = """\
apiVersion: v1
kind: Pod
metadata:
  name: pair
  namespace: tools
spec:
  containers:
{comment}
    - name: first
      image: registry.example.com/first:1.0.0
      securityContext:
        privileged: true
    - name: second
      image: registry.example.com/second:1.0.0
      securityContext:
        privileged: true
"""


def test_comment_above_a_nested_block_covers_findings_inside_that_block_only(tmp_path: Path) -> None:
    comment = '  # configsentry:ignore CS-AWS-010 reason="bastion, reviewed"'
    result = _scan_text(tmp_path, "main.tf", GROUP.replace("{first_comment}", comment))
    (ssh,) = _of(result, "CS-AWS-010")
    assert ssh.suppressed and ssh.location.start_line == 8
    assert any("ignore comment at line 3" in note for note in ssh.notes)
    assert all(not f.suppressed for f in result.findings if f.rule_id != "CS-AWS-010")
    assert any(f.location.start_line == 15 for f in result.findings), "the second ingress block still reports"


def test_comment_above_a_list_item_covers_that_container_only(tmp_path: Path) -> None:
    comment = '    # configsentry:ignore CS-K8S-001 reason="needs the host"'
    result = _scan_text(tmp_path, "pod.yaml", TWO_CONTAINERS.replace("{comment}", comment))
    first, second = sorted(_of(result, "CS-K8S-001"), key=lambda f: f.location.start_line)
    assert first.suppressed and not second.suppressed


def test_stacked_comments_and_a_document_separator_still_reach_the_resource(tmp_path: Path) -> None:
    above = (
        '# configsentry:ignore CS-K8S-001 reason="node agent"\n'
        "# an ordinary comment\n"
        '# configsentry:ignore CS-K8S-013 reason="writes its state"\n'
        "---\n"
    )
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above=above, annotations="", trailing=""))
    assert [f.suppressed for f in _of(result, "CS-K8S-001")] == [True]
    assert [f.suppressed for f in _of(result, "CS-K8S-013")] == [True]


def test_directive_text_inside_a_string_is_not_a_comment(tmp_path: Path) -> None:
    lines = [
        'description = "see # configsentry:ignore CS-AWS-001 reason=x"',
        "name: 'it is # configsentry:ignore CS-K8S-001 reason=x'",
        "image: registry.example.com/app#configsentry:ignore CS-K8S-001 reason=x",
    ]
    assert parse_directives(lines[:1]) == []
    assert parse_directives(lines[1:], yaml=True) == []
    text = 'resource "aws_s3_bucket" "site" {\n  bucket = "cs-suppress-site"\n  acl    = "public-read"\n'
    text += '  tags   = { note = "# configsentry:ignore CS-AWS-001 reason=x" }\n}\n'
    assert [f.suppressed for f in _of(_scan_text(tmp_path, "main.tf", text), "CS-AWS-001")] == [False]


def test_comment_after_a_closed_string_or_an_apostrophe_is_still_a_comment() -> None:
    hcl = 'acl = "public-read" // configsentry:ignore CS-AWS-001 reason="public website"'
    assert [d.rules for d in parse_directives([hcl])] == [("CS-AWS-001",)]
    yaml_line = "description: it's fine # configsentry:ignore CS-K8S-001 reason=accepted"
    (directive,) = parse_directives([yaml_line], yaml=True)
    assert directive.reason == "accepted" and directive.problem == ""


def test_unquoted_reason_runs_to_the_expiry_or_the_end_of_the_line() -> None:
    (first,) = parse_directives(["# configsentry:ignore CS-AWS-001 reason=public website expires=2099-01-01", "x = 1"])
    assert first.reason == "public website" and first.expires is not None and first.problem == ""
    (second,) = parse_directives(["# configsentry:ignore CS-AWS-001 expires=2099-01-01 reason=public website", "x = 1"])
    assert second.reason == "public website" and second.expires == first.expires


def test_free_text_instead_of_a_reason_is_reported(tmp_path: Path) -> None:
    acl = 'acl = "public-read" # configsentry:ignore CS-AWS-001 because it is a website'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    (finding,) = _of(result, "CS-AWS-001")
    assert not finding.suppressed and any("not applied" in note for note in finding.notes)
    assert any(n.kind == "warning" and "because" in n.message and n.line == 3 for n in result.notices)


def test_reason_text_is_sanitised(tmp_path: Path) -> None:
    escape = chr(0x1B)
    acl = f'acl = "public-read" # configsentry:ignore CS-AWS-001 reason="ok{escape}[31m red{escape}[0m"'
    result = _scan_text(tmp_path, "main.tf", BUCKET.format(acl_line=acl))
    (finding,) = _of(result, "CS-AWS-001")
    assert finding.suppressed and finding.suppression_reason is not None
    assert escape not in finding.suppression_reason


def test_annotation_that_is_not_a_string_is_reported(tmp_path: Path) -> None:
    annotations = "\n  annotations:\n    configsentry.io/ignore: [CS-K8S-001]"
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above="", annotations=annotations, trailing=""))
    assert [f.suppressed for f in _of(result, "CS-K8S-001")] == [False]
    assert any(n.kind == "warning" and "annotation" in n.message and n.line == 7 for n in result.notices)


def test_suppressed_combined_finding_adds_no_bonus_to_the_score() -> None:
    plain = scan(EXPOSED, Config(), strict=True)
    ignore = IgnoreEntry(rule="CS-RISK-001", resource="Deployment/shop/web", reason="compensating control")
    accepted = scan(EXPOSED, Config(ignore=[ignore]), strict=True)
    before = next(r for r in plain.risks if r.resource == "Deployment/shop/web")
    after = next(r for r in accepted.risks if r.resource == "Deployment/shop/web")
    assert any("CS-RISK-001" in factor for factor in before.factors)
    assert not any("CS-RISK-001" in factor for factor in after.factors)
    assert after.score < before.score and after.findings == before.findings - 1


def test_suppressed_and_baselined_are_separate_states(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    first = _scan_text(project, "main.tf", TWO_BUCKETS)
    baseline_file = tmp_path / "known.json"
    write_baseline(baseline_file, first)
    config = Config(baseline=str(baseline_file), ignore=[IgnoreEntry(rule="CS-AWS-001", reason="accepted")])
    again = _scan_text(project, "main.tf", TWO_BUCKETS, config)
    (acl,) = _of(again, "CS-AWS-001")
    assert acl.suppressed and not acl.baselined
    assert all(f.baselined for f in again.findings if f.rule_id != "CS-AWS-001")


# --------------------------------------------------------------------------- nothing in a directive is dropped

ONE = 'resource "aws_s3_bucket_acl" "a" {\n  bucket = "b"\n  acl    = "public-read" ##COMMENT\n}\n'


def _accepted(tmp_path: Path, text: str, rule_id: str = "CS-AWS-001", name: str = "main.tf") -> list[bool]:
    return [f.suppressed for f in _of(_scan_text(tmp_path, name, text), rule_id)]


def _warnings(result: ScanResult) -> list[tuple[int | None, str]]:
    return [(n.line, n.message) for n in result.notices if n.kind == "warning"]


@pytest.mark.parametrize(
    "tail",
    [
        'reason="ok" expire=2020-01-01',
        'reason="ok" expires: 2020-01-01',
        'reason="ok" until 2020-01-01',
        'reason="ok expires=2020-01-01',
        'reason="ok expires=2020-01-01"',
        'reason="ok, expiry: 2020-01-01"',
        "reason=ok expire=2020-01-01",
        "reason=ok, expires: 2020-01-01",
        'reason="ok" expires=2099-01-01 expires=2020-01-01',
        'expires=2099-01-01 to be checked reason="ok"',
    ],
)
def test_a_directive_with_text_that_is_not_understood_is_not_applied(tmp_path: Path, tail: str) -> None:
    """A misspelt expiry date was dropped without a word, so the suppression never ended (Phase 14)."""
    result = _scan_text(tmp_path, "main.tf", ONE.replace("##COMMENT", f"# configsentry:ignore CS-AWS-001 {tail}"))
    (finding,) = _of(result, "CS-AWS-001")
    assert not finding.suppressed and any("not applied" in note for note in finding.notes)
    assert [line for line, message in _warnings(result) if "not applied" in message] == [3]


@pytest.mark.parametrize(
    "tail",
    [
        'reason="public website"',
        "reason='public website'  ",
        "reason=public website",
        'reason="public website" expires=2099-01-01',
        'Reason="public website" Expires=2099-01-01',
        'expires=2099-01-01, reason="public website"',
        'reason="public website" # ticket 4711',
        'reason="the certificate expires in May"',
    ],
)
def test_a_directive_that_is_understood_is_applied(tmp_path: Path, tail: str) -> None:
    result = _scan_text(tmp_path, "main.tf", ONE.replace("##COMMENT", f"# configsentry:ignore CS-AWS-001 {tail}"))
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [True] and _warnings(result) == []


def test_two_directives_in_one_comment_both_count(tmp_path: Path) -> None:
    first = '# configsentry:ignore CS-AWS-004 reason="scratch"'
    second = "# configsentry:ignore CS-AWS-005 reason=also expires=2020-01-01"
    text = f"{first} {second}\n" + BUCKET.format(acl_line="")
    result = _scan_text(tmp_path, "main.tf", text)
    assert [f.suppression_reason for f in _of(result, "CS-AWS-004")] == ["scratch"]
    (second,) = _of(result, "CS-AWS-005")
    assert not second.suppressed and any("expired on 2020-01-01" in note for note in second.notes)


@pytest.mark.parametrize(
    "entry",
    [
        "CS-K8S-001: expires=2020-01-01 node agent",
        "CS-K8S-001: node agent expire=2020-01-01",
        "CS-K8S-001: node agent expires: 2020-01-01",
    ],
)
def test_an_annotation_with_a_misplaced_or_misspelt_expiry_is_not_applied(tmp_path: Path, entry: str) -> None:
    annotations = f'\n  annotations:\n    configsentry.io/ignore: "{entry}"'
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above="", annotations=annotations, trailing=""))
    assert [f.suppressed for f in _of(result, "CS-K8S-001")] == [False]
    assert [line for line, message in _warnings(result) if "expires=YYYY-MM-DD" in message] == [7]


# --------------------------------------------------------------------------- comments, and texts that look like one


def test_every_form_of_a_line_comment_counts(tmp_path: Path) -> None:
    for sign in ("#", "//", "##", "///", "#\t", "//  "):
        text = f'{sign}configsentry:ignore CS-AWS-001 reason="website"\n' + ONE.replace("##COMMENT", "")
        assert _accepted(tmp_path, text) == [True], sign
    pod = POD.format(above='## configsentry:ignore CS-K8S-001 reason="agent"\n', annotations="", trailing="")
    assert _accepted(tmp_path, pod, "CS-K8S-001", "pod.yaml") == [True]


def test_comments_between_a_directive_and_its_block_do_not_matter(tmp_path: Path) -> None:
    between = "\n/* a note */\n/* one\n   two */  // three\n\n"
    text = '# configsentry:ignore CS-AWS-001 reason="website"' + between + ONE.replace("##COMMENT", "")
    assert _accepted(tmp_path, text) == [True]


@pytest.mark.parametrize(
    "comment",
    [
        '/* configsentry:ignore CS-AWS-001 reason="website" */',
        '# accepted: configsentry:ignore CS-AWS-001 reason="website"',
        '/*\n  # configsentry:ignore CS-AWS-001 reason="website"\n*/',
    ],
)
def test_a_directive_that_cannot_count_where_it_stands_is_said(tmp_path: Path, comment: str) -> None:
    result = _scan_text(tmp_path, "main.tf", comment + "\n" + ONE.replace("##COMMENT", ""))
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [False]
    place = 2 if comment.startswith("/*\n") else 1
    assert [line for line, message in _warnings(result) if "was not applied" in message] == [place]


def test_words_about_the_directive_are_not_a_directive(tmp_path: Path) -> None:
    text = "# see configsentry:ignore in the documentation\n" + ONE.replace("##COMMENT", "")
    assert _warnings(_scan_text(tmp_path, "main.tf", text)) == []


def test_a_directive_after_which_nothing_follows_is_said(tmp_path: Path) -> None:
    text = ONE.replace("##COMMENT", "") + '# configsentry:ignore CS-AWS-001 reason="too late"\n'
    result = _scan_text(tmp_path, "main.tf", text)
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [False]
    assert [line for line, message in _warnings(result) if "was not applied" in message] == [5]


HOWTO = """\
apiVersion: v1
kind: Pod
metadata:
  name: agent
  namespace: tools
  annotations:
    howto: |
      To accept this put the following above the container:
      # configsentry:ignore CS-K8S-001 reason="node agent"
spec:
  containers:
    - name: a
      image: registry.example.com/a:1.0.0
      securityContext: {privileged: true}
"""


@pytest.mark.parametrize(
    "header",
    [
        "howto: |",
        "howto: >-",
        "howto: |2  # a comment",
        "howto: !!str |",
        'howto: "',
        "howto: '",
    ],
)
def test_a_text_of_several_lines_in_yaml_does_not_accept_what_follows_it(tmp_path: Path, header: str) -> None:
    """The last line of such a text was read as a comment about the next key: the whole pod was accepted."""
    text = HOWTO.replace("howto: |", header)
    if header[-1] in "\"'":
        text = text.replace('reason="node agent"', "reason=ok" + header[-1])
    result = _scan_text(tmp_path, "pod.yaml", text)
    assert result.resources and [f.suppressed for f in _of(result, "CS-K8S-001")] == [False]


def test_a_list_entry_that_is_a_text_ends_where_yaml_ends_it(tmp_path: Path) -> None:
    text = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: agent, namespace: tools}\nspec:\n  containers:\n"
        "    - command:\n        - |\n          # configsentry:ignore CS-K8S-001 reason=text\n"
        '      # configsentry:ignore CS-K8S-001 reason="a comment"\n'
        "      securityContext: {privileged: true}\n      name: a\n      image: registry.example.com/a:1.0.0\n"
    )
    result = _scan_text(tmp_path, "pod.yaml", text)
    (finding,) = _of(result, "CS-K8S-001")
    assert finding.suppression_reason == "a comment"


def test_a_heredoc_does_not_accept_what_follows_it(tmp_path: Path) -> None:
    for marker in ("<<EOF", "<<-EOF"):
        text = (
            f'locals {{\n  howto = {marker}\n# configsentry:ignore CS-AWS-001 reason="text"\n\nEOF\n}}\n'
            + ONE.replace("##COMMENT", "")
        )
        assert _accepted(tmp_path, text) == [False], marker


def test_a_directive_in_a_script_accepts_a_secret_of_that_script(tmp_path: Path) -> None:
    script = (
        '# configsentry:ignore CS-SEC-004 reason="test account"\nexport A_PASSWORD=Zq7mLp2vB9x\n'
        'export B_PASSWORD=Kd93jsPqLm20 # configsentry:ignore CS-SEC-004 reason="another one"\n'
        "export C_PASSWORD=Wv41xTnRb77k\n"
    )
    text = f'resource "aws_instance" "a" {{\n  user_data = <<EOF\n{script}EOF\n}}\n'
    result = _scan_text(tmp_path, "main.tf", text)
    found = {f.location.start_line: f.suppression_reason for f in _of(result, "CS-SEC-004")}
    assert found == {4: "test account", 5: "another one", 6: None}
    config_map = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: n}\ndata:\n  run.sh: |\n"
    config_map += "".join(f"    {line}\n" for line in script.splitlines()).replace("CS-SEC-004", "CS-K8S-033")
    result = _scan_text(tmp_path, "config.yaml", config_map)
    found = {f.location.start_line: f.suppression_reason for f in _of(result, "CS-K8S-033")}
    assert found == {7: "test account", 8: "another one", 9: None}


def test_a_text_inside_an_interpolation_is_not_a_comment(tmp_path: Path) -> None:
    inner = '"${"b # configsentry:ignore CS-AWS-001 reason=x"}"'
    text = ONE.replace('acl    = "public-read" ##COMMENT', f'acl = "public-read"\n  tags = {{ note = {inner} }}')
    assert _accepted(tmp_path, text) == [False]
    after = (
        ONE.replace("##COMMENT", "")
        .replace('"b"', '"${"b"}"')
        .replace('"public-read"', '"${"public"}-read" # configsentry:ignore CS-AWS-001 reason="website"')
    )
    assert _accepted(tmp_path, after) == [True]


def test_a_directive_in_a_file_with_values(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('variable "db_password" {}\n', encoding="utf-8")
    text = 'db_password = "Zq7!mLp2vB9x" # configsentry:ignore CS-SEC-004 reason="test account"\n'
    assert _accepted(tmp_path, text, "CS-SEC-004", "prod.tfvars") == [True]


def test_a_file_full_of_directives_is_read_in_time_that_grows_with_its_length(tmp_path: Path) -> None:
    import time

    line = '# configsentry:ignore CS-AWS-001 reason="website"\n'
    started = time.perf_counter()
    assert _accepted(tmp_path, line * 40_000 + ONE.replace("##COMMENT", "")) == [True]
    pod = POD.format(above=line.replace("CS-AWS", "CS-K8S") * 40_000, annotations="", trailing="")
    assert _accepted(tmp_path, pod, "CS-K8S-001", "pod.yaml") == [True]
    assert time.perf_counter() - started < 15


# --------------------------------------------------------------------------- rules that do not exist


def test_an_id_that_is_no_rule_is_said_wherever_it_stands(tmp_path: Path) -> None:
    comment = '# configsentry:ignore CS-AWS-001, CS-AWS-999 reason="website"'
    result = _scan_text(tmp_path, "main.tf", ONE.replace("##COMMENT", comment))
    assert [f.suppressed for f in _of(result, "CS-AWS-001")] == [True]
    assert [(line, "CS-AWS-999" in message) for line, message in _warnings(result)] == [(3, True)]
    annotations = '\n  annotations:\n    configsentry.io/ignore: "CS-K8S-999: node agent"'
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above="", annotations=annotations, trailing=""))
    assert [line for line, message in _warnings(result) if "CS-K8S-999" in message] == [7]


def test_a_rule_that_is_switched_off_is_still_a_rule(tmp_path: Path) -> None:
    comment = '# configsentry:ignore CS-AWS-001 reason="website"'
    config = Config(disabled_rules=["CS-AWS-001"])
    assert _warnings(_scan_text(tmp_path, "main.tf", ONE.replace("##COMMENT", comment), config)) == []


# --------------------------------------------------------------------------- annotations


def test_entries_of_an_annotation_may_stand_on_lines_of_their_own(tmp_path: Path) -> None:
    annotations = (
        "\n  annotations:\n    configsentry.io/ignore: |\n      CS-K8S-001: node agent, needs the\n        host\n"
        "      CS-K8S-013: writes its state expires=2099-01-01"
    )
    result = _scan_text(tmp_path, "pod.yaml", POD.format(above="", annotations=annotations, trailing=""))
    assert [f.suppression_reason for f in _of(result, "CS-K8S-001")] == ["node agent, needs the host"]
    assert [f.suppression_reason for f in _of(result, "CS-K8S-013")] == ["writes its state"]


STATEFUL_SET = """\
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  volumeClaimTemplates:
    - metadata: {name: data, annotations: {CLAIM: "CS-K8S-001: node agent"}}
      spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
  template:
    metadata: {labels: {app: web}, annotations: {POD: "CS-K8S-001: node agent"}}
    spec:
      containers: [{name: app, image: "registry.example.com/app:1.4.2", securityContext: {privileged: true}}]
"""


@pytest.mark.parametrize(("place", "accepted"), [("POD", True), ("CLAIM", False)])
def test_an_annotation_covers_the_part_whose_metadata_it_stands_in(tmp_path: Path, place: str, accepted: bool) -> None:
    text = STATEFUL_SET.replace(place, "configsentry.io/ignore")
    result = _scan_text(tmp_path, "web.yaml", text)
    assert [f.suppressed for f in _of(result, "CS-K8S-001")] == [accepted]
    assert [f.suppressed_by for f in _of(result, "CS-K8S-001")] == ["annotation" if accepted else ""]


# --------------------------------------------------------------------------- patterns of the settings file

SITE0, SITE1 = "aws_s3_bucket_acl.site[0]", "aws_s3_bucket_acl.site[1]"


@pytest.mark.parametrize(
    ("pattern", "accepted"),
    [
        ("aws_s3_bucket_acl.site[0]", {SITE0}),
        ("aws_s3_bucket_acl.site[*]", {SITE0, SITE1}),
        ("aws_s3_bucket_acl.site", {SITE0, SITE1}),
        ("aws_s3_bucket_acl.site?", {"aws_s3_bucket_acl.site0"}),
        ('aws_s3_bucket_acl.each["a"]', {'aws_s3_bucket_acl.each["a"]'}),
        ('*["a"]', {'aws_s3_bucket_acl.each["a"]'}),
        ("aws_s3_bucket_acl.[!s]*", set()),
    ],
)
def test_a_bracket_in_a_resource_pattern_is_a_bracket(tmp_path: Path, pattern: str, accepted: set[str]) -> None:
    """`site[0]` was read as a set of characters: it covered `site0` and not `site[0]` (Phase 14)."""
    addresses = (SITE0, SITE1, "aws_s3_bucket_acl.site0", 'aws_s3_bucket_acl.each["a"]')
    document = plan([change(address, {"bucket": "b", "acl": "public-read"}) for address in addresses])
    config = Config(ignore=[IgnoreEntry(rule="CS-AWS-001", resource=pattern, reason="website")])
    result = _scan_text(tmp_path, "plan.json", json.dumps(document), config, target="plan.json")
    assert {f.resource for f in _of(result, "CS-AWS-001")} == set(addresses)
    assert {f.resource for f in _of(result, "CS-AWS-001") if f.suppressed} == accepted


# --------------------------------------------------------------------------- what the baseline has on record

OPEN_POLICY = """\
variable "principal" {}
resource "aws_s3_bucket_policy" "p" {
  bucket = "cs-baseline"
  policy = jsonencode({
    Statement = [{ Sid = "Read", Effect = "Allow", Action = ACTION, Resource = "*", Principal = PRINCIPAL }]
  })
}
"""


def _policy(principal: str, action: str = '"s3:GetObject"') -> str:
    return OPEN_POLICY.replace("PRINCIPAL", principal).replace("ACTION", action)


def _recorded(tmp_path: Path, before: str, after: str, rule_id: str) -> list[tuple[str, bool]]:
    """Status and "in baseline" of a rule's findings in `after`, with the baseline made from `before`."""
    project = tmp_path / "project"
    project.mkdir()
    baseline = tmp_path / "known.json"
    write_baseline(baseline, _scan_text(project, "main.tf", before))
    result = _scan_text(project, "main.tf", after, Config(baseline=str(baseline)))
    return [(f.status, f.baselined) for f in _of(result, rule_id)]


def test_a_recorded_question_does_not_cover_the_confirmed_finding(tmp_path: Path) -> None:
    assert _recorded(tmp_path, _policy("var.principal"), _policy('"*"'), "CS-AWS-002") == [("fail", False)]


def test_a_recorded_question_covers_the_question(tmp_path: Path) -> None:
    text = _policy("var.principal")
    assert _recorded(tmp_path, text, "\n\n" + text, "CS-AWS-002") == [("unknown", True)]


@pytest.mark.parametrize(
    ("before", "after", "covered"),
    [("unknown", "unknown", True), ("unknown", "fail", False), ("fail", "fail", True), ("fail", "unknown", True)],
)
def test_the_state_on_record_decides_when_the_place_is_the_same(
    tmp_path: Path, before: str, after: str, covered: bool
) -> None:
    result = _scan_text(tmp_path, "main.tf", ONE.replace("##COMMENT", ""))
    (finding,) = _of(result, "CS-AWS-001")
    known = tmp_path / "known.json"
    write_baseline(known, result.model_copy(update={"findings": [finding.model_copy(update={"status": before})]}))
    now = finding.model_copy(update={"status": after})
    assert apply_baseline([now], load_baseline(known)) == int(covered) and now.baselined is covered


def test_the_identity_of_a_question_is_not_the_wording_of_its_reason(tmp_path: Path) -> None:
    """The reason names the variable and is worded by ConfigSentry; both may change without a new question."""
    text = (
        'variable "NAME" {}\nresource "aws_db_instance" "d" {\n  engine = "mysql"\n  storage_encrypted = var.NAME\n}\n'
    )
    assert _recorded(tmp_path, text.replace("NAME", "a"), text.replace("NAME", "b"), "CS-AWS-021") == [
        ("unknown", True)
    ]


def test_a_statement_that_was_changed_is_looked_at_again(tmp_path: Path) -> None:
    """With a `Sid` it kept its place in the baseline whatever became of its actions (Phase 14)."""
    before, after = _policy('"*"'), _policy('"*"', '"s3:*"')
    assert _recorded(tmp_path, before, after, "CS-AWS-002") == [("fail", False)]


def test_a_baseline_of_an_earlier_version_keeps_its_meaning(tmp_path: Path) -> None:
    """Entries without a status cover the finding in both states, as they did when they were written."""
    result = _scan_text(tmp_path, "main.tf", _policy("var.principal"))
    document = create_baseline(result)
    questions = [entry for entry in document["findings"] if entry.pop("status", "") == "unknown"]
    assert questions and all(set(entry) == {"fingerprint", "rule_id", "resource", "file"} for entry in questions)
    known = tmp_path / "known.json"
    known.write_text(json.dumps(document), encoding="utf-8")
    again = _scan_text(tmp_path, "main.tf", _policy("var.principal"), Config(baseline=str(known)))
    assert again.findings and all(f.baselined for f in again.findings)


def test_a_status_in_a_baseline_that_does_not_exist_is_an_error(tmp_path: Path) -> None:
    entry = {"fingerprint": "0" * 32, "status": "maybe"}
    known = tmp_path / "known.json"
    known.write_text(json.dumps({"version": 1, "findings": [entry]}), encoding="utf-8")
    with pytest.raises(ConfigError, match="status"):
        load_baseline(known)

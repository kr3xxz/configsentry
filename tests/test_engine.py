"""Engine tests: rule loading, validation, selection, execution, unknown handling."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import pytest

from configsentry.config import Config, ConfigError, IgnoreEntry
from configsentry.engine import RuleLoadError, load_builtin_rules, load_rules_from_dir, run_rules
from configsentry.graph import ResourceGraph
from configsentry.models import Match, Resource, Rule, Severity
from configsentry.scanner import load_resources, scan
from helpers import FIXTURES

ACL_FAIL = FIXTURES / "terraform" / "CS-AWS-001" / "fail"

CUSTOM_RULE = """\
id: CS-USR-001
title: Bucket has no Owner tag
severity: LOW
category: Availability/Hygiene
source: terraform
resource_types: [aws_s3_bucket]
description: Every bucket must name its owner.
rationale: Unowned buckets are not reviewed.
remediation: Add an Owner tag.
fix_snippet: |
  tags = { Owner = "team-name" }
references: ["Internal tagging standard"]
fail_when:
  path: tags.Owner
  missing: true
message: "{resource} has no Owner tag"
"""


def _python_rule(check: object, rule_id: str = "CS-TST-900", types: tuple[str, ...] = ("aws_s3_bucket",)) -> Rule:
    return Rule(
        id=rule_id,
        title="test rule",
        severity=Severity.LOW,
        category="Encryption",
        source="terraform",
        resource_types=types,
        description="d",
        rationale="r",
        remediation="m",
        fix_snippet="f",
        references=("ref",),
        check=check,  # type: ignore[arg-type]
    )


def test_builtin_rules_load_with_unique_ids() -> None:
    rules = load_builtin_rules()
    ids = [rule.id for rule in rules]
    assert len(ids) == len(set(ids))
    assert "CS-AWS-001" in ids and "CS-K8S-001" in ids


def test_builtin_rules_include_yaml_and_python_rules() -> None:
    origins = {rule.id: rule.origin for rule in load_builtin_rules()}
    assert origins["CS-AWS-001"].endswith(".yaml")
    assert origins["CS-AWS-003"].endswith(".py")


def test_bad_rule_file_gives_a_clear_error_with_the_file_name(tmp_path: Path) -> None:
    (tmp_path / "broken_rule.yaml").write_text(CUSTOM_RULE.replace("severity: LOW", "severity: SEVERE"), "utf-8")
    with pytest.raises(RuleLoadError) as error:
        load_rules_from_dir(tmp_path)
    assert "broken_rule.yaml" in str(error.value)
    assert "severity" in str(error.value)


def test_rule_file_that_is_not_yaml_gives_a_clear_error(tmp_path: Path) -> None:
    (tmp_path / "garbage.yaml").write_text("id: [unclosed\n", "utf-8")
    with pytest.raises(RuleLoadError, match=r"garbage\.yaml"):
        load_rules_from_dir(tmp_path)


def test_duplicate_rule_id_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "one.yaml").write_text(CUSTOM_RULE, "utf-8")
    (tmp_path / "two.yaml").write_text(CUSTOM_RULE, "utf-8")
    with pytest.raises(RuleLoadError, match="CS-USR-001"):
        load_rules_from_dir(tmp_path)


def test_user_rule_may_not_reuse_a_builtin_id(tmp_path: Path) -> None:
    (tmp_path / "clash.yaml").write_text(CUSTOM_RULE.replace("CS-USR-001", "CS-AWS-001"), "utf-8")
    with pytest.raises(RuleLoadError, match="CS-AWS-001"):
        scan(ACL_FAIL, Config(rules_dir=str(tmp_path)))


def test_user_yaml_rule_runs_and_python_in_the_rules_folder_is_never_imported(tmp_path: Path) -> None:
    marker = tmp_path / "imported.txt"
    (tmp_path / "custom.yaml").write_text(CUSTOM_RULE, "utf-8")
    (tmp_path / "evil.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n", "utf-8")
    (tmp_path / "complex_evil.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n", "utf-8")
    result = scan(ACL_FAIL, Config(rules_dir=str(tmp_path)))
    custom = [f for f in result.findings if f.rule_id == "CS-USR-001"]
    assert {f.resource for f in custom} == {"aws_s3_bucket.legacy_inline", "aws_s3_bucket.site"}
    assert custom[0].message == f"{custom[0].resource} has no Owner tag"
    assert not marker.exists()


def test_missing_rules_folder_is_a_load_error(tmp_path: Path) -> None:
    with pytest.raises(RuleLoadError):
        scan(ACL_FAIL, Config(rules_dir=str(tmp_path / "nope")))


def test_unknown_value_yields_unknown_not_fail() -> None:
    result = scan(ACL_FAIL, Config())
    statuses = {
        f.status for f in result.findings if f.rule_id == "CS-AWS-001" and f.resource == "aws_s3_bucket_acl.unknown"
    }
    assert statuses == {"unknown"}
    known = {f.status for f in result.findings if f.rule_id == "CS-AWS-001" and f.resource == "aws_s3_bucket_acl.site"}
    assert known == {"fail"}


def test_unknown_findings_are_separate_from_failures() -> None:
    result = scan(ACL_FAIL, Config())
    assert all(f.status == "fail" for f in result.active_findings)
    assert any(f.rule_id == "CS-AWS-001" for f in result.needs_review)
    assert not {id(f) for f in result.active_findings} & {id(f) for f in result.needs_review}


def test_rules_run_only_on_matching_resource_types() -> None:
    loaded = load_resources(ACL_FAIL, Config())
    seen: list[str] = []

    def check(resource: Resource, ctx: object) -> Iterable[Match]:
        seen.append(resource.type)
        return ()

    rule = _python_rule(check, types=("aws_s3_bucket_acl",))
    run_rules([rule], loaded.resources, ResourceGraph(loaded.resources), Config())
    assert seen and set(seen) == {"aws_s3_bucket_acl"}


def test_wildcard_resource_type_runs_on_every_resource_of_the_source() -> None:
    loaded = load_resources(ACL_FAIL, Config())
    seen: set[str] = set()

    def check(resource: Resource, ctx: object) -> Iterable[Match]:
        seen.add(resource.type)
        return ()

    run_rules([_python_rule(check, types=("*",))], loaded.resources, ResourceGraph(loaded.resources), Config())
    assert {"aws_s3_bucket", "aws_s3_bucket_acl", "variable"} <= seen


def test_rule_timings_are_recorded() -> None:
    result = scan(ACL_FAIL, Config())
    timings = result.stats["rule_timings"]
    assert "CS-AWS-001" in timings
    assert all(isinstance(value, float) and value >= 0 for value in timings.values())
    assert set(timings) == {rule.id for rule in load_builtin_rules() if not rule.combined}


def test_findings_are_sorted_and_repeatable() -> None:
    first = scan(ACL_FAIL, Config()).findings
    second = scan(ACL_FAIL, Config()).findings
    assert [f.model_dump() for f in first] == [f.model_dump() for f in second]
    keys = [(-f.severity.rank, f.location.file, f.location.start_line, f.rule_id, f.resource_id) for f in first]
    assert keys == sorted(keys)


@pytest.mark.parametrize("files", [{}, {"readme.md": "# rules"}, {"later.yaml": "# nothing yet\n"}])
def test_a_rules_folder_without_a_rule_is_an_error(tmp_path: Path, files: dict[str, str]) -> None:
    """Somebody who names a folder counts on its rules. The usual cause is the folder one level up."""
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    with pytest.raises(RuleLoadError, match=r"no rule in the rules folder"):
        load_rules_from_dir(tmp_path)


def test_disabled_and_enabled_rule_lists() -> None:
    without = scan(ACL_FAIL, Config(disabled_rules=["CS-AWS-001"]))
    assert not [f for f in without.findings if f.rule_id == "CS-AWS-001"]
    only = scan(ACL_FAIL, Config(enabled_rules=["CS-AWS-001"]))
    assert {f.rule_id for f in only.findings} == {"CS-AWS-001"}


def test_a_rule_that_does_not_exist_cannot_be_the_only_one_enabled() -> None:
    """A gate that runs no rule because of a typing mistake would always pass."""
    with pytest.raises(ConfigError, match=r"enabled_rules.*CS-AWS-999"):
        scan(ACL_FAIL, Config(enabled_rules=["CS-AWS-001", "CS-AWS-999"]))


def test_only_rules_that_build_on_others_cannot_report_anything() -> None:
    with pytest.raises(ConfigError, match=r"enabled_rules.*CS-RISK-001"):
        scan(ACL_FAIL, Config(enabled_rules=["CS-RISK-001"]))
    assert scan(ACL_FAIL, Config(enabled_rules=["CS-RISK-003", "CS-AWS-004"])).notices == []
    (notice,) = scan(ACL_FAIL, Config(enabled_rules=["CS-RISK-001", "CS-AWS-004"])).notices
    assert "CS-RISK-001" in notice.message and "CS-K8S-001" in notice.message


def test_every_combined_rule_reports_when_only_it_and_what_it_names_are_enabled() -> None:
    reported = set()
    for rule in load_builtin_rules():
        if rule.combined:
            result = scan(FIXTURES / "risk", Config(enabled_rules=[rule.id, *rule.needs]), strict=True)
            reported |= {f.rule_id for f in result.findings if f.rule_id == rule.id}
    assert reported == {f"CS-RISK-00{number}" for number in range(1, 6)}


def test_a_setting_that_names_a_rule_that_does_not_exist_is_said() -> None:
    config = Config(
        disabled_rules=["CS-AWS-998", "CS-AWS-001"],
        severity_overrides={"CS-AWS-997": Severity.LOW, "CS-AWS-002": Severity.LOW},
        ignore=[IgnoreEntry(rule="CS-AWS-996", reason="x"), IgnoreEntry(rule="CS-AWS-003", reason="x")],
    )
    said = [(n.kind, n.file, n.message) for n in scan(ACL_FAIL, config).notices]
    assert said == [
        ("warning", "", "disabled_rules names CS-AWS-998, which is not a rule; it has no effect"),
        ("warning", "", "ignore names CS-AWS-996, which is not a rule; it has no effect"),
        ("warning", "", "severity_overrides names CS-AWS-997, which is not a rule; it has no effect"),
    ]


def test_severity_override_changes_the_finding_severity() -> None:
    result = scan(ACL_FAIL, Config(severity_overrides={"CS-AWS-001": "low"}))
    severities = {f.severity for f in result.findings if f.rule_id == "CS-AWS-001"}
    assert severities == {Severity.LOW}


def test_finding_carries_rule_metadata_and_location() -> None:
    result = scan(ACL_FAIL, Config())
    finding = next(
        f for f in result.findings if f.resource == "aws_s3_bucket.legacy_inline" and f.rule_id == "CS-AWS-001"
    )
    assert finding.title and finding.remediation and finding.fix_snippet and finding.references
    assert finding.category == "Network Exposure" and finding.severity == Severity.HIGH
    assert finding.location.file == "main.tf" and finding.location.start_line == 3
    assert "aws_s3_bucket.legacy_inline" in finding.message
    assert "public-read" in finding.evidence
    assert finding.path == "acl"
    assert len(finding.fingerprint) == 32


def test_crashing_rule_becomes_a_notice_unless_strict() -> None:
    loaded = load_resources(ACL_FAIL, Config())

    def check(resource: Resource, ctx: object) -> Iterable[Match]:
        raise RuntimeError("boom")

    rule = _python_rule(check)
    output = run_rules([rule], loaded.resources, ResourceGraph(loaded.resources), Config())
    assert not output.findings
    assert any("CS-TST-900" in notice.message for notice in output.notices)
    with pytest.raises(RuntimeError):
        run_rules([rule], loaded.resources, ResourceGraph(loaded.resources), Config(), strict=True)


def test_fingerprint_survives_moved_lines(tmp_path: Path) -> None:
    body = 'resource "aws_s3_bucket" "b" {\n  bucket = "moved"\n  acl    = "public-read"\n}\n'
    (tmp_path / "main.tf").write_text(body, "utf-8")
    before = next(f for f in scan(tmp_path, Config()).findings if f.rule_id == "CS-AWS-001")
    (tmp_path / "main.tf").write_text("# a new comment\n\n\n" + body, "utf-8")
    after = next(f for f in scan(tmp_path, Config()).findings if f.rule_id == "CS-AWS-001")
    assert after.location.start_line == before.location.start_line + 3
    assert after.fingerprint == before.fingerprint


def test_fingerprint_differs_per_resource_and_rule(tmp_path: Path) -> None:
    result = scan(ACL_FAIL, Config())
    prints = [f.fingerprint for f in result.findings]
    assert len(prints) == len(set(prints))

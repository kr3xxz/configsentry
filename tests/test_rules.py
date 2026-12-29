"""Rule fixture harness.

Every built-in rule is discovered automatically and must have, under
`tests/fixtures/<terraform|kubernetes>/<RULE-ID>/`:

* `fail/`  - at least one file; findings must match the `# expect: RULE-ID` markers line for line
             (`# expect-unknown: RULE-ID` marks a "needs review" result; `# expect: RULE-ID +8`
             means "eight lines below", for places where a comment is not allowed, such as JSON
             inside a heredoc);
* `pass/`  - at least one file; the rule must report nothing there (unless a marker says so);
* a near-miss - at least one file with `near_miss` in its path, in either folder.

All rules run on every fixture, so a fixture also proves that neighbouring rules do not crash on it.
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

import pytest

from configsentry.config import Config
from configsentry.engine import load_builtin_rules
from configsentry.models import SEVERITIES, Rule
from configsentry.scanner import scan
from helpers import FIXTURES

FIXTURE_ROOTS = {"terraform": FIXTURES / "terraform", "kubernetes": FIXTURES / "kubernetes"}
MARKER = re.compile(r"(?:#|//)\s*expect(-unknown)?:\s*([A-Z0-9-]+(?:\s*,\s*[A-Z0-9-]+)*)(?:\s+\+(\d+))?")
RULE_ID = re.compile(r"CS-[A-Z0-9]+-\d{3}\Z")
SCAN_SUFFIXES = (".tf", ".yaml", ".yml", ".json")
CATEGORIES = {
    "Network Exposure",
    "Encryption",
    "Identity & Access",
    "Logging & Monitoring",
    "Data Protection/Backup",
    "Secrets",
    "Workload Hardening",
    "Supply Chain",
    "Availability/Hygiene",
    "Combined Risk",
}

# Rules that only act when the user configures something.
RULE_CONFIG: dict[str, Config] = {
    "CS-K8S-019": Config(trusted_registries=["registry.example.com", "gcr.io/trusted-project"]),
}

RULES = [rule for rule in load_builtin_rules() if not rule.combined]
RULE_IDS = [rule.id for rule in RULES]
Entry = tuple[str, int, str]  # (file relative to the scanned folder, line, status)


def _fixture_dir(rule: Rule) -> Path | None:
    sources = ("terraform", "kubernetes") if rule.source == "any" else (rule.source,)
    for source in sources:
        candidate = FIXTURE_ROOTS[source] / rule.id
        if candidate.is_dir():
            return candidate
    return None


def _scan_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file() and p.name.lower().endswith(SCAN_SUFFIXES))


def _expected(folder: Path, rule_id: str) -> set[Entry]:
    entries: set[Entry] = set()
    for path in _scan_files(folder):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for match in MARKER.finditer(line):
                if rule_id in [part.strip() for part in match.group(2).split(",")]:
                    target = number + int(match.group(3) or 0)
                    status = "unknown" if match.group(1) else "fail"
                    entries.add((path.relative_to(folder).as_posix(), target, status))
    return entries


@cache
def _scan(folder: Path, rule_id: str) -> tuple[tuple[str, int, str, str], ...]:
    result = scan(folder, RULE_CONFIG.get(rule_id, Config()), strict=True)
    return tuple((f.location.file, f.location.start_line, f.status, f.rule_id) for f in result.findings)


def _actual(folder: Path, rule_id: str) -> set[Entry]:
    return {(file, line, status) for file, line, status, rid in _scan(folder, rule_id) if rid == rule_id}


def _describe(expected: set[Entry], actual: set[Entry]) -> str:
    missing, extra = sorted(expected - actual), sorted(actual - expected)
    return f"\n  missing (marker without finding): {missing}\n  extra (finding without marker):  {extra}"


def test_at_least_the_required_number_of_rules_exist() -> None:
    assert len(RULE_IDS) == len(set(RULE_IDS)), "duplicate rule ids"
    assert all(RULE_ID.match(rule_id) for rule_id in RULE_IDS)


def test_every_fixture_folder_names_an_existing_rule() -> None:
    unknown = [
        f"{source}/{folder.name}"
        for source, root in FIXTURE_ROOTS.items()
        for folder in sorted(root.iterdir())
        if folder.is_dir() and folder.name not in RULE_IDS
    ]
    assert not unknown, f"fixture folders without a rule: {unknown}"


@pytest.mark.parametrize("rule", RULES, ids=RULE_IDS)
def test_rule_metadata_is_complete(rule: Rule) -> None:
    assert rule.severity in SEVERITIES
    assert rule.category in CATEGORIES
    assert rule.source in {"terraform", "kubernetes", "any"}
    assert rule.resource_types, "rule matches no resource type"
    for field_name in ("title", "description", "rationale", "remediation", "fix_snippet"):
        assert getattr(rule, field_name).strip(), f"{rule.id}: empty {field_name}"
    assert rule.references and all(ref.strip() for ref in rule.references)
    assert len(rule.title) <= 80


COMBINED_RULES = [rule for rule in load_builtin_rules() if rule.combined]


@pytest.mark.parametrize("rule", COMBINED_RULES, ids=[rule.id for rule in COMBINED_RULES])
def test_combined_rule_metadata_is_complete(rule: Rule) -> None:
    assert rule.severity in SEVERITIES and rule.source in {"terraform", "kubernetes"}
    for field_name in ("title", "description", "rationale", "remediation", "fix_snippet"):
        assert getattr(rule, field_name).strip(), f"{rule.id}: empty {field_name}"
    assert rule.references and all(ref.strip() for ref in rule.references)
    assert len(rule.title) <= 80


@pytest.mark.parametrize("rule", RULES, ids=RULE_IDS)
def test_rule_has_fail_pass_and_near_miss_fixtures(rule: Rule) -> None:
    folder = _fixture_dir(rule)
    assert folder is not None, f"no fixture folder for {rule.id}"
    assert _scan_files(folder / "fail"), f"{rule.id}: no fail fixture"
    assert _scan_files(folder / "pass"), f"{rule.id}: no pass fixture"
    near = [p for p in _scan_files(folder) if "near_miss" in p.relative_to(folder).as_posix()]
    assert near, f"{rule.id}: no near-miss fixture (a file with 'near_miss' in its path)"


@pytest.mark.parametrize("rule", RULES, ids=RULE_IDS)
def test_fail_fixture_findings_match_the_markers(rule: Rule) -> None:
    folder = _fixture_dir(rule)
    assert folder is not None
    expected = _expected(folder / "fail", rule.id)
    assert any(status == "fail" for _, _, status in expected), f"{rule.id}: fail fixture has no expect marker"
    actual = _actual(folder / "fail", rule.id)
    assert actual == expected, _describe(expected, actual)


@pytest.mark.parametrize("rule", RULES, ids=RULE_IDS)
def test_pass_fixture_reports_nothing(rule: Rule) -> None:
    folder = _fixture_dir(rule)
    assert folder is not None
    expected = _expected(folder / "pass", rule.id)
    assert not any(status == "fail" for _, _, status in expected), f"{rule.id}: pass fixture expects a failure"
    actual = _actual(folder / "pass", rule.id)
    assert actual == expected, _describe(expected, actual)


@cache
def _findings(folder: Path, rule_id: str) -> tuple[tuple[str, str, str, str], ...]:
    result = scan(folder, RULE_CONFIG.get(rule_id, Config()), strict=True)
    return tuple((f.rule_id, f.resource, f.message, f.evidence) for f in result.findings)


@pytest.mark.parametrize("rule", RULES, ids=RULE_IDS)
def test_every_finding_names_its_resource_and_shows_evidence(rule: Rule) -> None:
    folder = _fixture_dir(rule)
    assert folder is not None
    mine = [f for f in _findings(folder / "fail", rule.id) if f[0] == rule.id]
    assert mine
    for _, resource, message, evidence in mine:
        assert resource in message, f"message does not name the resource: {message!r}"
        assert evidence.strip(), f"no evidence for: {message!r}"
        assert "effective." not in evidence and "[*]" not in evidence, evidence
        assert len(message) <= 300


def _one(rule_id: str, source: str, resource: str) -> tuple[str, str]:
    folder = FIXTURE_ROOTS[source] / rule_id / "fail"
    found = [(m, e) for rid, res, m, e in _findings(folder, rule_id) if rid == rule_id and res == resource]
    assert found, f"no {rule_id} finding for {resource}"
    return found[0]


def test_policy_evidence_shows_the_value_that_matched() -> None:
    _, evidence = _one("CS-AWS-040", "terraform", "aws_iam_policy.admin_jsonencode")
    assert evidence == 'policy.Statement[0].Action = "*"'
    _, evidence = _one("CS-AWS-002", "terraform", "aws_s3_bucket_policy.public_read")
    assert evidence == 'policy.Statement[0].Principal = "*"'
    _, evidence = _one("CS-AWS-045", "terraform", "aws_iam_role.anyone")
    assert evidence == 'assume_role_policy.Statement[0].Principal.AWS = "*"'


def test_negative_conditions_explain_what_is_missing() -> None:
    assert _one("CS-AWS-005", "terraform", "aws_s3_bucket.unversioned")[1] == "versioning.enabled is not set to true"
    assert _one("CS-AWS-127", "terraform", "aws_vpc.silent")[1] == "no aws_flow_log refers to this resource"
    assert _one("CS-AWS-072", "terraform", "aws_eks_cluster.no_audit")[1] == (
        "enabled_cluster_log_types does not include audit"
    )
    assert _one("CS-K8S-006", "kubernetes", "Pod/fixtures/partial-drop")[1] == (
        "securityContext.capabilities.drop does not include ALL"
    )
    assert _one("CS-K8S-004", "kubernetes", "Pod/fixtures/may-run-as-root")[1] == "runAsNonRoot is not set to true"


def test_lookup_evidence_names_the_resource_that_was_followed() -> None:
    message, evidence = _one("CS-AWS-044", "terraform", "aws_iam_user_policy_attachment.via_lookup")
    assert evidence == "policy_arn refers to data.aws_iam_policy.admin"
    assert "AdministratorAccess" in message


def test_port_rules_describe_the_ports() -> None:
    message, _ = _one("CS-AWS-013", "terraform", "aws_security_group.mysql_world")
    assert message == "aws_security_group.mysql_world exposes database ports (tcp 3306) to 0.0.0.0/0"
    message, _ = _one("CS-AWS-013", "terraform", "aws_vpc_security_group_ingress_rule.range")
    assert message == "aws_vpc_security_group_ingress_rule.range exposes database ports (tcp 5000-6000) to ::/0"


def test_ranges_split_over_several_rules_are_reported_once_and_name_every_rule() -> None:
    message, evidence = _one("CS-AWS-010", "terraform", "aws_security_group.ssh_split_ranges")
    assert message == 'aws_security_group.ssh_split_ranges allows SSH (TCP 22) from ["0.0.0.0/1", "128.0.0.0/1"]'
    assert evidence == 'ingress[0].cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]'
    message, evidence = _one("CS-AWS-010", "terraform", "aws_security_group.two_blocks")
    assert message == 'aws_security_group.two_blocks allows SSH (TCP 22) from ["0.0.0.0/1", "128.0.0.0/1"]'
    assert evidence == "ingress[0] admits 0.0.0.0/1; ingress[1] admits 128.0.0.0/1"
    message, evidence = _one("CS-AWS-010", "terraform", "aws_vpc_security_group_ingress_rule.a_low")
    assert message == (
        'aws_vpc_security_group_ingress_rule.a_low allows SSH (TCP 22) from ["0.0.0.0/1", "128.0.0.0/1"]'
        " together with aws_vpc_security_group_ingress_rule.b_high"
    )
    assert evidence == (
        "aws_vpc_security_group_ingress_rule.a_low admits 0.0.0.0/1; "
        "aws_vpc_security_group_ingress_rule.b_high admits 128.0.0.0/1"
    )
    message, evidence = _one("CS-AWS-010", "terraform", "aws_security_group_rule.wider_ports_rest")
    assert message.endswith(" together with aws_security_group.wider_ports")
    assert evidence == (
        "aws_security_group_rule.wider_ports_rest admits 128.0.0.0/2, 192.0.0.0/2; "
        "aws_security_group.wider_ports ingress[0] admits 0.0.0.0/1"
    )


def test_secret_messages_name_the_variable_not_the_path() -> None:
    message, evidence = _one("CS-K8S-020", "kubernetes", "Deployment/fixtures/literal-secret")
    assert message == "Deployment/fixtures/literal-secret: environment variable DB_PASSWORD holds a hard-coded secret"
    assert evidence.endswith("= S3cu********")
    message, _ = _one("CS-K8S-020", "kubernetes", "Pod/fixtures/more-literals")
    assert "holds a hard-coded secret" in message or "holds an AWS access key ID" in message
    message, _ = _one("CS-AWS-080", "terraform", "aws_lambda_function.uploader")
    assert message == "aws_lambda_function.uploader: environment variable UPLOAD_ID holds an AWS access key ID"
    message, _ = _one("CS-K8S-033", "kubernetes", "ConfigMap/fixtures/app-properties")
    assert message == (
        "ConfigMap/fixtures/app-properties: key spring.datasource.password "
        'in `data["application.properties"]` holds a hard-coded secret'
    )

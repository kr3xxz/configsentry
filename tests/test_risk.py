"""Exposure analysis, risk score and combined-risk findings on hand-built scenarios."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest

from configsentry.config import Config
from configsentry.engine import load_builtin_rules
from configsentry.models import Finding, ResourceRisk, ScanResult, Severity
from configsentry.risk import compute_score
from configsentry.scanner import scan
from helpers import FIXTURES

RISK = FIXTURES / "risk"


@cache
def _scan(name: str) -> ScanResult:
    return scan(RISK / name, Config(), strict=True)


def _risk(name: str, address: str) -> ResourceRisk:
    found = [r for r in _scan(name).risks if r.resource == address]
    assert len(found) == 1, f"expected one risk entry for {address}, got {len(found)}"
    return found[0]


def _combined(name: str, rule_id: str) -> list[Finding]:
    return [f for f in _scan(name).findings if f.rule_id == rule_id]


# --------------------------------------------------------------------------- AWS instances


def test_public_instance_is_internet_exposed_with_a_full_path() -> None:
    risk = _risk("aws_instances", "aws_instance.web")
    assert risk.exposure == "internet"
    assert risk.exposure_path == (
        "aws_instance.web (associate_public_ip_address = true)"
        " <- aws_security_group.web (0.0.0.0/0 on tcp 22)"
        " <- aws_subnet.public (route to aws_internet_gateway.gw)"
    )


def test_public_instance_with_split_cidrs_is_internet_exposed() -> None:
    risk = _risk("aws_instances_split", "aws_instance.split")
    assert risk.exposure == "internet"
    assert "the whole internet (0.0.0.0/1, 128.0.0.0/1) on tcp 22" in risk.exposure_path


def test_public_instance_behind_two_half_rules_is_internet_exposed() -> None:
    risk = _risk("aws_instances_split", "aws_instance.two_rules")
    assert risk.exposure == "internet"
    assert "aws_security_group.two_rules (the whole internet (0.0.0.0/1, 128.0.0.0/1) on tcp 22)" in risk.exposure_path


def test_incomplete_ranges_and_half_a_default_route_are_not_the_internet() -> None:
    assert _risk("aws_instances_split", "aws_instance.incomplete").exposure == "internal"
    assert _risk("aws_instances_split", "aws_instance.half_route").exposure == "internal"


def test_split_default_route_counts_as_a_route_to_the_internet() -> None:
    risk = _risk("aws_instances_split", "aws_instance.split_route")
    assert risk.exposure == "internet"
    assert "routes to aws_internet_gateway.gw that together cover the internet" in risk.exposure_path


def test_instance_in_private_subnet_is_internal() -> None:
    risk = _risk("aws_instances", "aws_instance.internal")
    assert risk.exposure == "internal"
    assert "aws_subnet.private" in risk.exposure_path


def test_instance_with_unknown_security_group_source_is_unknown() -> None:
    risk = _risk("aws_instances", "aws_instance.uncertain")
    assert risk.exposure == "unknown"
    assert "not known statically" in risk.exposure_path


def test_exposed_instance_ranks_above_the_same_instance_in_a_private_subnet() -> None:
    assert _risk("aws_instances", "aws_instance.web").score > _risk("aws_instances", "aws_instance.internal").score


def test_imdsv1_plus_admin_role_plus_internet_is_a_combined_finding() -> None:
    findings = _combined("aws_instances", "CS-RISK-002")
    assert [f.resource for f in findings] == ["aws_instance.web"]
    finding = findings[0]
    assert finding.severity == Severity.CRITICAL and finding.category == "Combined Risk"
    assert finding.status == "fail"
    assert any(part.startswith("CS-AWS-032") for part in finding.parts)
    assert any("aws_iam_role.admin" in part and "AdministratorAccess" in part for part in finding.parts)
    assert any(part.startswith("exposure: aws_instance.web") for part in finding.parts)
    assert finding.location.file == "main.tf"
    assert len(finding.fingerprint) == 32


def test_administrator_role_is_marked_sensitive() -> None:
    role = _risk("aws_instances", "aws_iam_role.admin")
    assert role.sensitive and "administrator" in role.sensitivity_reason


# --------------------------------------------------------------------------- AWS databases


def test_public_database_with_open_group_is_internet_exposed() -> None:
    risk = _risk("aws_databases", "aws_db_instance.public_db")
    assert risk.exposure == "internet"
    assert risk.exposure_path == (
        "aws_db_instance.public_db (publicly_accessible = true) <- aws_security_group.db_open (0.0.0.0/0 on tcp 5432)"
    )
    assert risk.sensitive and risk.sensitivity_reason == "database"


def test_private_and_guarded_databases_are_internal() -> None:
    assert _risk("aws_databases", "aws_db_instance.private_db").exposure == "internal"
    guarded = _risk("aws_databases", "aws_db_instance.guarded_db")
    assert guarded.exposure == "internal"
    assert "no attached security group admits the internet" in guarded.exposure_path


def test_unencrypted_database_on_the_internet_ranks_above_the_private_one() -> None:
    public = _risk("aws_databases", "aws_db_instance.public_db")
    private = _risk("aws_databases", "aws_db_instance.private_db")
    assert public.score > private.score > 0


def test_internet_database_without_encryption_is_a_combined_finding() -> None:
    findings = _combined("aws_databases", "CS-RISK-004")
    assert [f.resource for f in findings] == ["aws_db_instance.public_db"]
    assert any(part.startswith("CS-AWS-021") for part in findings[0].parts)


# --------------------------------------------------------------------------- S3


def test_bucket_exposure_follows_acl_policy_and_public_access_block() -> None:
    public = _risk("aws_buckets", "aws_s3_bucket.public")
    assert public.exposure == "internet"
    assert public.exposure_path == "aws_s3_bucket.public <- aws_s3_bucket_acl.public (public ACL)"
    by_policy = _risk("aws_buckets", "aws_s3_bucket.policy_public")
    assert by_policy.exposure == "internet"
    assert by_policy.exposure_path == (
        "aws_s3_bucket.policy_public <- aws_s3_bucket_policy.policy_public (policy allows any principal)"
    )
    blocked = _risk("aws_buckets", "aws_s3_bucket.blocked")
    assert blocked.exposure == "internal"
    assert "aws_s3_bucket_public_access_block.blocked" in blocked.exposure_path
    assert _risk("aws_buckets", "aws_s3_bucket.private").exposure == "internal"


def test_public_bucket_without_encryption_is_a_combined_finding() -> None:
    findings = _combined("aws_buckets", "CS-RISK-003")
    assert [f.resource for f in findings] == ["aws_s3_bucket.public"]
    assert findings[0].severity == Severity.HIGH
    assert _risk("aws_buckets", "aws_s3_bucket.public").score > _risk("aws_buckets", "aws_s3_bucket.private").score


# --------------------------------------------------------------------------- load balancers


def test_target_of_an_internet_facing_load_balancer_is_exposed_through_it() -> None:
    assert _risk("aws_load_balancer", "aws_lb.front").exposure == "internet"
    assert _risk("aws_load_balancer", "aws_lb.back").exposure == "internal"
    app = _risk("aws_load_balancer", "aws_instance.app")
    assert app.exposure == "internet"
    assert app.exposure_path == "aws_instance.app <- aws_lb_target_group.app <- aws_lb.front (internet-facing)"
    assert _risk("aws_load_balancer", "aws_instance.jobs").exposure == "internal"


# --------------------------------------------------------------------------- Kubernetes


@pytest.mark.parametrize(
    ("address", "exposure", "path"),
    [
        ("Deployment/shop/web", "internet", "Deployment/shop/web <- Service/shop/web (LoadBalancer)"),
        ("Deployment/shop/api", "internet", "Deployment/shop/api <- Service/shop/api (ClusterIP) <- Ingress/shop/api"),
        ("Deployment/shop/admin-ui", "internet", "Deployment/shop/admin-ui <- Service/shop/admin (NodePort)"),
        ("Service/shop/web", "internet", "Service/shop/web (LoadBalancer)"),
        ("Service/shop/api", "internet", "Service/shop/api (ClusterIP) <- Ingress/shop/api"),
        ("Ingress/shop/api", "internet", "Ingress/shop/api"),
    ],
)
def test_kubernetes_exposure_paths(address: str, exposure: str, path: str) -> None:
    risk = _risk("k8s_exposed", address)
    assert (risk.exposure, risk.exposure_path) == (exposure, path)


def test_workload_without_a_service_is_internal_even_if_labels_match_elsewhere() -> None:
    worker = _risk("k8s_exposed", "Deployment/shop/worker")
    assert worker.exposure == "internal"


def test_host_network_workload_is_unknown() -> None:
    agent = _risk("k8s_exposed", "DaemonSet/shop/node-agent")
    assert agent.exposure == "unknown"
    assert "node" in agent.exposure_path


def test_exposed_privileged_workload_is_a_combined_finding_and_ranks_higher() -> None:
    findings = _combined("k8s_exposed", "CS-RISK-001")
    assert [f.resource for f in findings] == ["Deployment/shop/web"]
    assert any(part.startswith("CS-K8S-001") for part in findings[0].parts)
    assert _risk("k8s_exposed", "Deployment/shop/web").score > _risk("k8s_exposed", "Deployment/shop/worker").score


def test_cluster_admin_service_account_makes_the_workload_sensitive_and_combined() -> None:
    findings = _combined("k8s_admin", "CS-RISK-005")
    assert [f.resource for f in findings] == ["Deployment/ops/ops-console"]
    assert any("ClusterRoleBinding/deployer-admin" in part for part in findings[0].parts)
    console = _risk("k8s_admin", "Deployment/ops/ops-console")
    plain = _risk("k8s_admin", "Deployment/ops/plain")
    assert console.sensitive and "cluster-admin" in console.sensitivity_reason
    assert not plain.sensitive
    assert console.score > plain.score


# --------------------------------------------------------------------------- score formula


def test_score_of_a_single_high_finding_on_an_internal_plain_resource() -> None:
    score, factors = compute_score([Severity.HIGH], "internal", False, 0)
    assert score == 35.0
    assert factors == ["highest severity HIGH: 35"]


def test_score_formula_components() -> None:
    severities = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM]
    base, _ = compute_score(severities, "internal", False, 0)
    assert base == 61.0  # 50 + min(15, 0.2 * (35 + 20))
    assert compute_score(severities, "internet", False, 0)[0] == 91.5  # x1.5
    assert compute_score(severities, "unknown", False, 0)[0] == 73.2  # x1.2
    assert compute_score([Severity.MEDIUM], "internal", True, 0)[0] == 25.0  # x1.25
    assert compute_score([Severity.MEDIUM], "internet", True, 1)[0] == 47.5  # 20 x1.5 x1.25 + 10
    assert compute_score(severities, "internet", True, 2)[0] == 100.0  # capped


def test_score_is_zero_without_findings_and_other_findings_are_capped() -> None:
    assert compute_score([], "internet", True, 0)[0] == 0.0
    many = [Severity.CRITICAL] + [Severity.HIGH] * 10
    assert compute_score(many, "internal", False, 0)[0] == 65.0  # 50 + cap of 15


def test_exposure_multiplier_orders_internet_above_unknown_above_internal() -> None:
    scores = [compute_score([Severity.HIGH], state, False, 0)[0] for state in ("internet", "unknown", "internal")]
    assert scores == sorted(scores, reverse=True) and len(set(scores)) == 3


def test_risks_are_sorted_by_score_and_cover_every_resource_with_findings() -> None:
    result = _scan("aws_databases")
    scores = [r.score for r in result.risks]
    assert scores == sorted(scores, reverse=True)
    with_findings = {f.resource_id for f in result.findings if f.status == "fail"}
    assert with_findings <= {r.resource_id for r in result.risks}
    assert all(0.0 <= r.score <= 100.0 for r in result.risks)


def test_risk_factors_explain_the_score() -> None:
    public = _risk("aws_databases", "aws_db_instance.public_db")
    text = " | ".join(public.factors)
    assert "highest severity" in text and "internet exposure x1.5" in text and "sensitive (database) x1.25" in text
    assert "combined risk CS-RISK-004" in text


def test_combined_rules_are_part_of_the_rule_set_with_metadata() -> None:
    combined = [rule for rule in load_builtin_rules() if rule.combined]
    assert [rule.id for rule in combined] == [f"CS-RISK-00{n}" for n in range(1, 6)]
    for rule in combined:
        assert rule.category == "Combined Risk" and rule.check is None
        assert rule.severity in {Severity.HIGH, Severity.CRITICAL}
        assert rule.description and rule.rationale and rule.remediation and rule.references


def test_combined_findings_do_not_appear_without_their_parts(tmp_path: Path) -> None:
    result = scan(RISK / "k8s_exposed", Config(disabled_rules=["CS-K8S-001"]), strict=True)
    assert not [f for f in result.findings if f.rule_id == "CS-RISK-001"]


def test_companion_resources_inherit_exposure_and_sensitivity_from_their_parent() -> None:
    acl = _risk("aws_buckets", "aws_s3_bucket_acl.public")
    assert acl.exposure == "internet"
    assert (
        acl.exposure_path == "aws_s3_bucket_acl.public -> aws_s3_bucket.public <- aws_s3_bucket_acl.public (public ACL)"
    )
    assert acl.sensitive and acl.sensitivity_reason == "data bucket"
    assert _risk("aws_buckets", "aws_s3_bucket_acl.blocked").exposure == "internal"
    front = _risk("aws_load_balancer", "aws_lb_listener.front")
    assert front.exposure == "internet"
    assert front.exposure_path == "aws_lb_listener.front -> aws_lb.front (internet-facing)"
    assert _risk("aws_load_balancer", "aws_lb_listener.back").exposure == "internal"


def test_resources_that_grant_administrator_rights_are_sensitive() -> None:
    attachment = _risk("aws_instances", "aws_iam_role_policy_attachment.admin")
    assert attachment.sensitive and attachment.sensitivity_reason == "grants administrator rights"
    assert attachment.score == 43.8  # 35 (HIGH) x 1.25
    binding = _risk("k8s_admin", "ClusterRoleBinding/deployer-admin")
    assert binding.sensitive and binding.sensitivity_reason == "grants cluster-admin"


def test_public_acl_on_the_bucket_resource_outranks_the_same_acl_behind_a_block() -> None:
    assert (
        _risk("aws_buckets", "aws_s3_bucket_acl.public").score > _risk("aws_buckets", "aws_s3_bucket_acl.blocked").score
    )


def test_worked_example_in_the_risk_model_document_is_real_output() -> None:
    document = (Path(__file__).resolve().parents[1] / "docs" / "RISK_MODEL.md").read_text(encoding="utf-8")
    result = _scan("aws_databases")
    lines: list[str] = []
    for address in ("aws_db_instance.public_db", "aws_db_instance.guarded_db", "aws_db_instance.private_db"):
        risk = _risk("aws_databases", address)
        reason = risk.sensitivity_reason or "no"
        lines.append(f"{risk.resource}  score={risk.score}  exposure={risk.exposure}  sensitive={reason}")
        lines.append(f"  path: {risk.exposure_path}")
        for finding in result.findings:
            if finding.resource == address and finding.status == "fail":
                lines.append(f"  finding: {finding.rule_id} {finding.severity.value:8} {finding.title}")
        lines.extend(f"  factor:  {factor}" for factor in risk.factors)
    combined = _combined("aws_databases", "CS-RISK-004")[0]
    lines.append(f"combined finding: {combined.rule_id} {combined.severity.value} - {combined.message}")
    lines.extend(f"  part: {part}" for part in combined.parts)
    lines.extend(f"  {risk.score:5.1f}  {risk.exposure:8}  {risk.resource}" for risk in result.risks[:5])
    missing = [line for line in lines if line not in document]
    assert not missing, f"docs/RISK_MODEL.md no longer matches the real output: {missing}"

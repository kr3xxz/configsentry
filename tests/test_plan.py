"""Terraform plans in JSON as input: on their own, and together with the source they belong to."""

from __future__ import annotations

import copy
import json
import random
import time
from collections import Counter
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from configsentry import scan
from configsentry.cli import app
from configsentry.config import Config, ConfigError, IgnoreEntry
from configsentry.models import Finding, ScanResult
from configsentry.output import FORMATS, build_report, render
from configsentry.parsers.plan import MAX_PLAN_BYTES, PlanError, base_address, read_plan
from helpers import FIXTURES, line_of
from htmldom import parse
from planfile import SHOP, already_read, change, configured, const, plan, plan_of, ref, shop, ssh, ssh_config

PLAN = SHOP / "plan.json"
PASSWORD = "Zk7-Winter-Falcon-91"
MAIN = SHOP / "main.tf"


@cache
def _merged() -> ScanResult:
    return scan(SHOP, Config(), strict=True, plan=PLAN)


@cache
def _alone() -> ScanResult:
    return scan(PLAN, Config(), strict=True)


def _found(result: ScanResult, rule: str) -> dict[str, Finding]:
    return {f.resource: f for f in result.findings if f.rule_id == rule}


def _states(result: ScanResult, *rules: str) -> set[tuple[str, str, str]]:
    return {(f.rule_id, f.resource, f.status) for f in result.findings if f.rule_id in rules}


def _write(folder: Path, document: Any, name: str = "plan.json") -> Path:
    path = folder / name
    path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
    return path


def _scan_plan(folder: Path, document: dict[str, Any], config: Config | None = None) -> ScanResult:
    return scan(_write(folder, document), config or Config(), strict=True)


# --------------------------------------------------------------------------- the fixture


def test_the_plan_fixture_is_what_the_builder_writes() -> None:
    assert json.loads(PLAN.read_text(encoding="utf-8")) == shop()


OPEN_QUESTIONS = ("CS-AWS-010", "CS-AWS-033", "CS-AWS-032", "CS-AWS-003", "CS-AWS-021", "CS-AWS-002", "CS-AWS-100")
ANSWERS = {
    ("CS-AWS-010", "aws_security_group.admin", "fail"),
    ("CS-AWS-010", "module.network.aws_security_group.clients", "fail"),
    ("CS-AWS-033", "aws_instance.worker[0]", "fail"),
    ("CS-AWS-033", "aws_instance.worker[1]", "fail"),
    ("CS-AWS-032", "aws_instance.worker[0]", "fail"),
    ("CS-AWS-032", "aws_instance.worker[1]", "fail"),
    ("CS-AWS-003", 'aws_s3_bucket.data["exports"]', "fail"),
    ("CS-AWS-003", "aws_s3_bucket.site", "fail"),
    ("CS-AWS-021", "aws_db_instance.main", "fail"),
    ("CS-AWS-100", "module.queue.aws_sqs_queue.orders", "fail"),
}


def test_without_the_plan_the_source_leaves_questions_open() -> None:
    result = scan(SHOP, Config(), strict=True)
    assert len(result.needs_review) == 7
    assert {f.resource for f in result.needs_review} >= {"aws_security_group.admin", "aws_security_group.office"}


def test_the_plan_answers_what_the_source_leaves_open() -> None:
    result = _merged()
    assert result.needs_review == []
    assert _states(result, *OPEN_QUESTIONS) == ANSWERS | {("CS-AWS-002", "aws_s3_bucket_policy.site", "fail")}
    assert not [f for f in result.findings if "spare" in f.resource], "count = 0: there is no such instance"
    assert not [f for f in result.findings if f.resource == "aws_security_group.office"]


def test_findings_point_at_the_source() -> None:
    result = _merged()
    admin = _found(result, "CS-AWS-010")["aws_security_group.admin"]
    assert (admin.location.file, admin.location.start_line) == ("main.tf", line_of(MAIN, "[var.admin_cidr]"))
    assert '"0.0.0.0/0"' in admin.message or "0.0.0.0/0" in admin.message
    worker = _found(result, "CS-AWS-032")["aws_instance.worker[1]"]
    assert (worker.location.file, worker.location.start_line) == ("main.tf", line_of(MAIN, "var.imds_tokens"))
    queue = _found(result, "CS-AWS-100")["module.queue.aws_sqs_queue.orders"]
    assert queue.location.file == "modules/queue/main.tf"
    policy = _found(result, "CS-AWS-002")["aws_s3_bucket_policy.site"]
    assert policy.location.start_line == line_of(MAIN, 'Principal = "*"')
    assert {f.location.file for f in result.findings} == {"main.tf", "modules/queue/main.tf"}


def test_resources_of_a_remote_module_are_scanned_and_point_at_the_call() -> None:
    result = _merged()
    clients = _found(result, "CS-AWS-010")["module.network.aws_security_group.clients"]
    assert (clients.location.file, clients.location.start_line) == ("main.tf", line_of(MAIN, 'module "network"'))
    assert not [n for n in result.notices if "remote module" in n.message], "it was scanned after all"
    assert [n for n in scan(SHOP, Config()).notices if "remote module" in n.message]


def test_a_plan_on_its_own_gives_the_same_answers_except_what_is_not_known_yet() -> None:
    result = _alone()
    assert _states(result, *OPEN_QUESTIONS) == ANSWERS | {("CS-AWS-002", "aws_s3_bucket_policy.site", "unknown")}
    assert {f.location.file for f in result.findings} == {"plan.json"}
    text = PLAN.read_text(encoding="utf-8").split("\n")
    changes = next(i for i, line in enumerate(text) if '"resource_changes"' in line)
    for finding in result.findings:
        line = finding.location.start_line
        assert line > changes and json.dumps(finding.resource) in text[line - 1], finding.resource


def test_exposure_paths_follow_the_planned_instances() -> None:
    for result in (_merged(), _alone()):
        risks = {r.resource: r for r in result.risks}
        for index in (0, 1):
            worker = risks[f"aws_instance.worker[{index}]"]
            assert worker.exposure == "internet"
            assert "aws_security_group.admin (0.0.0.0/0 on tcp 22)" in worker.exposure_path


# --------------------------------------------------------------------------- every rule, through a plan


def _fixture_modules() -> list[Path]:
    folders = [*(FIXTURES / "terraform").glob("*/*"), *(FIXTURES / "risk").glob("*")]
    return sorted(folder for folder in folders if folder.is_dir() and any(folder.glob("*.tf")))


def _everything(result: ScanResult) -> tuple[Counter[Any], dict[str, Any]]:
    findings = Counter(
        (f.rule_id, f.resource, f.status, f.message, f.evidence, f.location.file, f.location.start_line)
        for f in result.findings
    )
    return findings, {r.resource_id: (r.exposure, r.exposure_path, r.score) for r in result.risks}


def test_a_plan_that_knows_no_more_than_the_source_changes_nothing(tmp_path: Path) -> None:
    """All fixtures of all Terraform rules: same findings, texts, lines, exposure and scores."""
    folders = _fixture_modules()
    assert len(folders) > 100
    for folder in folders:
        source = scan(folder, Config(), strict=True)
        path = _write(tmp_path, plan_of(r for r in source.resources if r.root == "."))
        assert _everything(scan(folder, Config(), strict=True, plan=path)) == _everything(source), folder


def test_a_plan_on_its_own_finds_what_the_source_finds(tmp_path: Path) -> None:
    """The exceptions: a policy text with one part that is known only after the apply is unknown as
    a whole, and a plan has no `locals`."""
    different = set()
    for folder in _fixture_modules():
        source = scan(folder, Config(), strict=True)
        own = {r.id for r in source.resources if (r.root == "." and r.kind in {"resource", "data"}) or "#" in r.id}
        result = scan(_write(tmp_path, plan_of(r for r in source.resources if r.root == ".")), Config(), strict=True)
        before = {(f.rule_id, f.resource): f.status for f in source.findings if f.resource_id in own}
        after = {(f.rule_id, f.resource): f.status for f in result.findings}
        for key in before.keys() | after.keys():
            if before.get(key) != after.get(key):
                different.add((*key, before.get(key), after.get(key)))
    assert different == {
        ("CS-AWS-002", "aws_s3_bucket_policy.public_read", "fail", "unknown"),
        ("CS-RISK-003", "aws_s3_bucket.site", "fail", None),  # follows from the line above
        ("CS-AWS-040", "aws_iam_policy.interpolated_resource", None, "unknown"),
        ("CS-AWS-041", "aws_iam_policy.interpolated_resource", None, "unknown"),
        ("CS-AWS-046", "aws_iam_policy.interpolated_resource", None, "unknown"),
        ("CS-AWS-121", "aws_elasticsearch_domain_policy.logs", None, "unknown"),
        ("CS-SEC-004", "locals#1", "fail", None),
    }


# --------------------------------------------------------------------------- secrets


def test_a_password_that_was_passed_in_is_masked_and_not_called_hard_coded() -> None:
    for result in (_merged(), _alone()):
        assert not [f for f in result.findings if f.rule_id.startswith("CS-SEC")]
        assert PASSWORD in result.secrets
        for fmt in FORMATS:
            assert PASSWORD not in render(fmt, result, Config()), fmt


def test_a_constant_in_the_configuration_is_still_a_hard_coded_secret(tmp_path: Path) -> None:
    after = {"identifier": "x", "password": PASSWORD, "storage_encrypted": True}
    config = {"identifier": const("x"), "password": const(PASSWORD), "storage_encrypted": const(True)}
    result = _scan_plan(tmp_path, plan([change("aws_db_instance.x", after)], [configured("aws_db_instance.x", config)]))
    assert [f.resource for f in result.findings if f.rule_id.startswith("CS-SEC")] == ["aws_db_instance.x"]
    assert PASSWORD not in render("json", result, Config())


def test_a_default_and_a_provider_key_are_found_in_a_plan(tmp_path: Path) -> None:
    key = "AKIA" + "Q3EGVEXAMPLX7TZ2"[:16]
    document = plan(
        [],
        [],
        variables={"db_password": PASSWORD},
        declared={"db_password": {"default": PASSWORD}},
        provider={"expressions": {"access_key": const(key), "region": const("eu-west-1")}},
    )
    found = {f.resource for f in _scan_plan(tmp_path, document).findings if f.rule_id.startswith("CS-SEC")}
    assert found == {"var.db_password", "provider.aws"}


def test_what_terraform_marks_as_sensitive_is_masked(tmp_path: Path) -> None:
    after = {"name": "x", "ingress": [ssh(["0.0.0.0/0"], description="The Quiet Harbour")]}
    document = plan(
        [change("aws_security_group.x", after, sensitive={"ingress": [{"description": True}], "name": True})],
        [configured("aws_security_group.x", {"name": ref("var.n"), "ingress": ssh_config(const(["0.0.0.0/0"]))})],
        variables={"n": "x", "token": "Seventeen Grey Geese"},
        declared={"n": {}, "token": {"sensitive": True}},
    )
    result = _scan_plan(tmp_path, document)
    assert {"The Quiet Harbour", "Seventeen Grey Geese"} <= result.secrets
    assert "0.0.0.0/0" not in result.secrets


def test_the_report_never_quotes_the_plan_file() -> None:
    """A real plan is one line. An excerpt of its start would show the values of the variables."""
    assert _alone().sources == {}
    report = build_report(_alone(), Config(), excerpts=True)
    assert all(not entry["excerpt"] for entry in report["findings"])


# --------------------------------------------------------------------------- known and unknown


def _instance(tmp_path: Path, unknown: dict[str, Any], expressions: dict[str, Any], **after: Any) -> ScanResult:
    values = {"ami": "ami-1", "instance_type": "t3.micro", **after}
    resource = configured("aws_instance.x", {"ami": const("ami-1"), **expressions})
    return _scan_plan(tmp_path, plan([change("aws_instance.x", values, unknown)], [resource]))


def test_known_after_apply_is_only_a_question_when_the_configuration_sets_it(tmp_path: Path) -> None:
    provider_decides = _instance(tmp_path, {"metadata_options": True, "root_block_device": True}, {})
    assert _states(provider_decides, "CS-AWS-032", "CS-AWS-034") == {
        ("CS-AWS-032", "aws_instance.x", "fail"),
        ("CS-AWS-034", "aws_instance.x", "fail"),
    }, "not set by anyone: the same as in the source"
    tokens = {"metadata_options": [{"http_tokens": ref("aws_ssm_parameter.t.value", "aws_ssm_parameter.t")}]}
    user_sets = _instance(tmp_path, {"metadata_options": [{"http_tokens": True}]}, tokens, metadata_options=[{}])
    assert _states(user_sets, "CS-AWS-032") == {("CS-AWS-032", "aws_instance.x", "unknown")}


def test_an_unknown_block_keeps_what_the_configuration_says_about_it(tmp_path: Path) -> None:
    """One unknown inside `ingress` makes Terraform call the whole set unknown."""
    blocks = [{**ssh_config(const(["0.0.0.0/0"]))[0], "security_groups": ref("aws_security_group.y.id")}]
    document = plan(
        [change("aws_security_group.x", {"name": "x"}, {"id": True, "ingress": True})],
        [configured("aws_security_group.x", {"name": const("x"), "ingress": blocks})],
    )
    assert _states(_scan_plan(tmp_path, document), "CS-AWS-010") == {("CS-AWS-010", "aws_security_group.x", "fail")}


def test_one_unknown_element_of_a_list_stays_in_its_place(tmp_path: Path) -> None:
    after = {"name": "x", "ingress": [ssh(["10.0.0.0/8", None])]}
    unknown = {"id": True, "ingress": [{"cidr_blocks": [False, True]}]}
    blocks = ssh_config(ref("aws_eip.y.public_ip", "aws_eip.y"))
    document = plan(
        [change("aws_security_group.x", after, unknown)],
        [configured("aws_security_group.x", {"name": const("x"), "ingress": blocks})],
    )
    resource = next(r for r in _scan_plan(tmp_path, document).resources if r.address == "aws_security_group.x")
    first, second = resource.attributes["ingress"][0]["cidr_blocks"]
    assert first == "10.0.0.0/8" and "aws_eip.y" in second.reason


def test_destroyed_and_deposed_objects_are_not_scanned(tmp_path: Path) -> None:
    open_group = {"name": "x", "ingress": [ssh(["0.0.0.0/0"])]}
    changes = [
        change("aws_security_group.gone", None, actions=("delete",), before=open_group),
        change("aws_security_group.forgotten", None, actions=("forget",), before=open_group),
        {**change("aws_security_group.old", open_group, actions=("delete", "create")), "deposed": "byebye12"},
        change("aws_security_group.new", open_group, actions=("delete", "create"), before=open_group),
    ]
    assert set(_found(_scan_plan(tmp_path, plan(changes)), "CS-AWS-010")) == {"aws_security_group.new"}


def test_existing_group_with_rules_of_their_own_is_reported_once(tmp_path: Path) -> None:
    """After the first apply the provider repeats standalone rules inside the group."""
    group = {"id": "sg-1", "name": "x", "ingress": [ssh(["0.0.0.0/0"])]}
    rule = {"security_group_id": "sg-1", "cidr_ipv4": "0.0.0.0/0", "ip_protocol": "tcp", "from_port": 22, "to_port": 22}
    ingress = "aws_vpc_security_group_ingress_rule.x"
    link = ref("aws_security_group.x.id", "aws_security_group.x")
    changes = [
        change("aws_security_group.x", group, actions=("no-op",), before=group),
        change(ingress, rule, actions=("no-op",), before=rule),
    ]
    resources = [
        configured("aws_security_group.x", {"name": const("x")}),
        configured(ingress, {"security_group_id": link}),
    ]
    assert set(_found(_scan_plan(tmp_path, plan(changes, resources)), "CS-AWS-010")) == {ingress}
    alone = _scan_plan(tmp_path, plan(changes[:1], resources[:1]))
    assert set(_found(alone, "CS-AWS-010")) == {"aws_security_group.x"}, "no other place says so"


DOCUMENT = """
data "aws_ssm_parameter" "reader" {
  name = "/shop/reader"
}

data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::shop-site/*"]
    principals {
      type        = "AWS"
      identifiers = [data.aws_ssm_parameter.reader.value]
    }
  }
}

resource "aws_s3_bucket_policy" "site" {
  bucket = "shop-site"
  policy = data.aws_iam_policy_document.read.json
}
"""


def _document_plan(reader: str, name: str = "data.aws_iam_policy_document.read") -> dict[str, Any]:
    principals = [{"identifiers": [reader], "type": "AWS"}]
    statement = {
        "actions": ["s3:GetObject"],
        "condition": [],
        "effect": "Allow",
        "not_actions": [],
        "not_principals": [],
        "not_resources": [],
        "principals": principals,
        "resources": ["arn:aws:s3:::shop-site/*"],
        "sid": "",
    }
    text = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::shop-site/*",
                    "Principal": {"AWS": reader},
                }
            ],
        }
    )
    document = "data.aws_iam_policy_document.read"
    blocks = [
        {
            "actions": const(["s3:GetObject"]),
            "resources": const(["arn:aws:s3:::shop-site/*"]),
            "principals": [
                {
                    "type": const("AWS"),
                    "identifiers": ref("data.aws_ssm_parameter.reader.value", "data.aws_ssm_parameter.reader"),
                }
            ],
        }
    ]
    return plan(
        [change("aws_s3_bucket_policy.site", {"bucket": "shop-site", "policy": text}, {"id": True})],
        [
            configured(document, {"statement": blocks}),
            configured(
                "aws_s3_bucket_policy.site",
                {
                    "bucket": const("shop-site"),
                    "policy": ref(f"{document}.json", document),
                },
            ),
        ],
        prior_state=already_read(name, {"id": "1", "json": text, "statement": [statement], "version": "2012-10-17"}),
    )


@pytest.mark.parametrize(("reader", "found"), [("*", 1), ("arn:aws:iam::123456789012:root", 0)])
def test_a_data_source_that_was_read_while_planning_is_known(tmp_path: Path, reader: str, found: int) -> None:
    folder = tmp_path / "infra"
    folder.mkdir()
    (folder / "main.tf").write_text(DOCUMENT, encoding="utf-8")
    assert [f.status for f in scan(folder, Config()).findings if f.rule_id == "CS-AWS-002"] == ["unknown"]
    path = _write(tmp_path, _document_plan(reader))
    for target, given in ((folder, path), (path, None)):
        result = scan(target, Config(), strict=True, plan=given)
        matches = [f for f in result.findings if f.rule_id == "CS-AWS-002"]
        assert [f.status for f in matches] == ["fail"] * found and result.needs_review == [], target
    assert not [n for n in scan(folder, Config(), plan=path).notices if n.kind == "warning"]


def test_a_data_source_with_count_is_scanned_once(tmp_path: Path) -> None:
    folder = tmp_path / "infra"
    folder.mkdir()
    source = DOCUMENT.replace('"read" {', '"read" {\n  count = 1').replace(".read.json", ".read[0].json")
    (folder / "main.tf").write_text(source, encoding="utf-8")
    path = _write(tmp_path, _document_plan("*", "data.aws_iam_policy_document.read[0]"))
    result = scan(folder, Config(), strict=True, plan=path)
    documents = [r.address for r in result.resources if r.type == "data.aws_iam_policy_document"]
    assert documents == ["data.aws_iam_policy_document.read[0]"]
    assert len([f for f in result.findings if f.rule_id == "CS-AWS-002"]) == 1


def test_without_a_configuration_part_only_the_variables_count_as_passed_in(tmp_path: Path) -> None:
    after = {"identifier": "x", "password": PASSWORD}
    document = plan([change("aws_db_instance.x", after)], variables={"other": "Mild-River-4417-Stone"})
    del document["configuration"]
    result = _scan_plan(tmp_path, document)
    assert [f.resource for f in result.findings if f.rule_id.startswith("CS-SEC")] == ["aws_db_instance.x"]


# --------------------------------------------------------------------------- references


def test_references_are_followed_through_variables_outputs_and_keys(tmp_path: Path) -> None:
    group = {"name": "g", "ingress": [ssh(["0.0.0.0/0"])]}
    machine = {"ami": "a", "instance_type": "t", "associate_public_ip_address": True}
    linked = {"id": True, "vpc_security_group_ids": True}
    changes = [
        change('module.net["a"].aws_security_group.g', group, {"id": True}),
        change('module.net["b"].aws_security_group.g', {"name": "g", "ingress": [ssh(["10.0.0.0/8"])]}, {"id": True}),
        change('module.app["a"].aws_instance.i', machine, linked),
        change('module.app["b"].aws_instance.i', machine, linked),
    ]
    modules = {
        "net": {
            "source": "./net",
            "for_each_expression": ref("var.names"),
            "module": {
                "outputs": {"group": {"expression": ref("aws_security_group.g.id", "aws_security_group.g")}},
                "resources": [configured("aws_security_group.g", {"name": const("g")})],
            },
        },
        "app": {
            "source": "./app",
            "for_each_expression": ref("var.names"),
            "expressions": {"groups": ref("module.net", "each.key")},
            "module": {
                "resources": [configured("aws_instance.i", {"vpc_security_group_ids": ref("var.groups")})],
                "variables": {"groups": {}},
            },
        },
    }
    # `module.net[each.key].group` is listed as `module.net`; with the output named it is exact.
    exact = copy.deepcopy(modules)
    exact["app"]["expressions"]["groups"] = ref("module.net.group", "module.net", "each.key")
    result = _scan_plan(tmp_path, plan(changes, modules=exact))
    exposure = {r.resource: r.exposure for r in result.risks if "aws_instance" in r.resource}
    assert exposure == {'module.app["a"].aws_instance.i': "internet", 'module.app["b"].aws_instance.i': "internal"}


def test_base_address_drops_instance_keys_only() -> None:
    assert base_address('module.a["x.y[0]"].module.b[3].aws_x.y["k\\"]."]') == "module.a.module.b.aws_x.y"
    assert base_address("data.aws_iam_policy_document.d[0]") == "data.aws_iam_policy_document.d"
    assert base_address("aws_x.y") == "aws_x.y"


# --------------------------------------------------------------------------- a plan that does not fit the source


def _pair(tmp_path: Path, source: str, document: dict[str, Any]) -> ScanResult:
    folder = tmp_path / "infra"
    folder.mkdir()
    (folder / "main.tf").write_text(source, encoding="utf-8")
    return scan(folder, Config(), strict=True, plan=_write(tmp_path, document))


GROUP = (
    'resource "aws_security_group" "{0}" {{\n  name = "{0}"\n  ingress {{\n    from_port = 22\n'
    '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }}\n}}\n'
)


def test_a_resource_the_plan_does_not_know_keeps_its_source_version(tmp_path: Path) -> None:
    document = plan(
        [change("aws_security_group.old", {"name": "old", "ingress": [ssh(["10.0.0.0/8"])]})],
        [configured("aws_security_group.old", {"name": const("old")})],
    )
    result = _pair(tmp_path, GROUP.format("old") + GROUP.format("new"), document)
    assert set(_found(result, "CS-AWS-010")) == {"aws_security_group.new"}
    (notice,) = [n for n in result.notices if n.kind == "warning"]
    assert "aws_security_group.new" in notice.message and "older" in notice.message


def test_a_planned_resource_without_source_is_still_scanned(tmp_path: Path) -> None:
    document = plan([change("aws_security_group.elsewhere", {"name": "e", "ingress": [ssh(["0.0.0.0/0"])]})])
    result = _pair(tmp_path, 'variable "x" {}\n', document)
    finding = _found(result, "CS-AWS-010")["aws_security_group.elsewhere"]
    assert finding.location.file == "plan.json"
    assert [n for n in result.notices if "aws_security_group.elsewhere" in n.message]


def test_an_incomplete_plan_is_named(tmp_path: Path) -> None:
    for extra, word in (({"errored": True}, "errors"), ({"complete": False}, "complete")):
        result = _scan_plan(tmp_path, plan([], **extra))
        assert [n for n in result.notices if n.kind == "warning" and word in n.message], extra


def test_other_roots_and_kubernetes_files_are_scanned_as_always(tmp_path: Path) -> None:
    folder = tmp_path / "infra"
    (folder / "other").mkdir(parents=True)
    (folder / "main.tf").write_text(GROUP.format("a"), encoding="utf-8")
    (folder / "other" / "main.tf").write_text(GROUP.format("a"), encoding="utf-8")
    (folder / "pod.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {hostNetwork: true}\n")
    document = plan([change("aws_security_group.a", {"name": "a", "ingress": [ssh(["10.0.0.0/8"])]})])
    result = scan(folder, Config(), strict=True, plan=_write(tmp_path, document))
    assert {f.resource_id for f in result.findings if f.rule_id == "CS-AWS-010"} == {"other:aws_security_group.a"}
    assert [f for f in result.findings if f.resource_type == "Pod"]


# --------------------------------------------------------------------------- suppressions


def test_ignores_written_for_the_source_hold_for_every_instance(tmp_path: Path) -> None:
    entry = IgnoreEntry(rule="CS-AWS-033", resource="aws_instance.worker", reason="a bastion on purpose")
    result = scan(SHOP, Config(ignore=[entry]), strict=True, plan=PLAN)
    assert {f.suppressed for f in result.findings if f.rule_id == "CS-AWS-033"} == {True}
    folder = tmp_path / "shop"
    folder.mkdir()
    text = MAIN.read_text(encoding="utf-8").replace(
        "    http_tokens = var.imds_tokens",
        '    http_tokens = var.imds_tokens # configsentry:ignore CS-AWS-032 reason="legacy agent"',
    )
    (folder / "main.tf").write_text(text, encoding="utf-8")
    result = scan(folder, Config(), strict=True, plan=PLAN)
    assert [f.suppressed for f in result.findings if f.rule_id == "CS-AWS-032"] == [True, True]


# --------------------------------------------------------------------------- which file is a plan


def test_a_plan_inside_a_scanned_folder_is_named_but_not_scanned() -> None:
    result = scan(SHOP, Config(), strict=True)
    (notice,) = [n for n in result.notices if n.file == "plan.json"]
    assert notice.kind == "not_scanned" and "--plan" in notice.message
    assert not [f for f in result.findings if f.location.file == "plan.json"]


def test_a_plan_may_be_named_when_it_lies_in_the_scanned_folder() -> None:
    assert not [n for n in _merged().notices if n.file == "plan.json"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_a_plan_on_one_line_in_any_encoding_powershell_writes(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / "plan.json"
    path.write_bytes(json.dumps(shop()).encode(encoding))
    result = scan(path, Config(), strict=True)
    assert _states(result, *OPEN_QUESTIONS) == _states(_alone(), *OPEN_QUESTIONS)
    assert {f.location.start_line for f in result.findings} == {1}


BROKEN: dict[str, tuple[bytes, str]] = {
    "empty": (b"", "not valid JSON"),
    "truncated": (json.dumps(shop()).encode()[:-40], "not valid JSON"),
    "a list": (b"[]", "not a Terraform plan"),
    "another document": (b'{"format_version": "1.0", "values": 3}', "not a Terraform plan"),
    "state": (b'{"format_version":"1.0","terraform_version":"1.9.8","values":{"root_module":{}}}', "state"),
    "binary plan": (b"PK\x03\x04" + bytes(200), "terraform show -json"),
    "ui log": (b'{"@level":"info","@message":"Terraform 1.9.8"}\n{"@level":"info"}\n', "terraform show -json"),
    "too deep": (b'{"a":' * 100_000 + b"1" + b"}" * 100_000, "nested too deeply"),
    "changes of another type": (
        b'{"format_version":"1.2","terraform_version":"1","resource_changes":{}}',
        "not a Terraform plan",
    ),
}


@pytest.mark.parametrize("name", BROKEN)
def test_a_plan_that_cannot_be_read_stops_the_scan(tmp_path: Path, name: str) -> None:
    data, words = BROKEN[name]
    path = tmp_path / "plan.json"
    path.write_bytes(data)
    with pytest.raises(PlanError, match=words):
        read_plan(path)
    assert issubclass(PlanError, ConfigError)
    result = CliRunner().invoke(app, ["scan", str(SHOP), "--plan", str(path)])
    assert result.exit_code == 2 and result.stderr.count("\n") == 1, result.stderr


def test_a_plan_over_the_size_limit_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_PLAN_BYTES == 50 * 1024 * 1024
    monkeypatch.setattr("configsentry.parsers.plan.MAX_PLAN_BYTES", 1000)
    with pytest.raises(PlanError, match="larger than"):
        read_plan(PLAN)


def test_odd_shapes_anywhere_in_a_plan_never_break_the_scan(tmp_path: Path) -> None:
    """Every kind of value in every place: no exception, and no rule that fails."""
    odd: list[Any] = [None, True, 0, "", "x", [], {}, [None], [[1]], {"references": 5}, {"constant_value": {}}, -1.5]
    source = random.Random(20261222)  # noqa: S311 - test data, not a secret

    def spots(node: Any, found: list[Callable[[Any], None]]) -> list[Callable[[Any], None]]:
        keys = node.keys() if isinstance(node, dict) else range(len(node)) if isinstance(node, list) else ()
        for key in keys:
            found.append(lambda value, node=node, key=key: node.__setitem__(key, value))
            spots(node[key], found)
        return found

    path = tmp_path / "plan.json"
    refused = 0
    for _ in range(150):
        document = shop()
        for place in source.sample(spots(document, []), 6):
            place(copy.deepcopy(source.choice(odd)))
        path.write_text(json.dumps(document), encoding="utf-8")
        for target, extra in ((path, None), (SHOP, path)):
            try:
                result = scan(target, Config(), strict=True, plan=extra)
            except PlanError:
                refused += 1
                continue
            render("json", result, Config())
    assert refused < 60, "most of them are still plans"


def test_hostile_names_in_a_plan_are_inert_in_every_format(tmp_path: Path) -> None:
    escape, override = chr(0x1B), chr(0x202E)
    key = f"<script>alert(1)</script>{escape}[31m{override}'{chr(92)}{chr(34)}]"
    address = f"aws_security_group.x[{json.dumps(key, ensure_ascii=False)}]"
    entry = {
        **change("aws_security_group.x", {"name": f"{escape}]0;owned", "ingress": [ssh(["0.0.0.0/0"])]}),
        "address": address,
        "index": key,
    }
    config = configured("aws_security_group.x", {"ingress": ref(f"var.{escape}[2J<img src=x>")})
    result = _scan_plan(tmp_path, plan([entry], [config], variables={f"<b>{escape}": "x"}))
    assert [f.rule_id for f in result.findings if f.status == "fail"][:1] == ["CS-AWS-010"]
    for fmt in FORMATS:
        text = render(fmt, result, Config())
        assert text.isascii() and escape not in text, fmt
        if fmt == "html":
            dom = parse(text)
            assert len(dom.find_all("script")) == 1 and not dom.find_all("img") and not dom.find_all("b")


def test_absurd_sizes_inside_a_plan_do_not_stop_the_scan(tmp_path: Path) -> None:
    """Half a megabyte of module steps in one address, and references that multiply instances."""
    long = "module.a." * 60_000 + "aws_security_group.x"
    open_group = {"name": "x", "ingress": [ssh(["0.0.0.0/0"])]}
    entry = {**change("aws_security_group.x", open_group), "address": long}
    count = 700
    groups = [change(f"aws_security_group.g[{index}]", {"name": "g"}) for index in range(count)]
    machines = [change(f"aws_instance.i[{index}]", {"ami": "a"}) for index in range(count)]
    resources = [
        configured("aws_security_group.g", {"name": const("g")}, count_expression=const(count)),
        configured("aws_instance.i", {"vpc_security_group_ids": ref("aws_security_group.g")}),
    ]
    started = time.perf_counter()
    result = _scan_plan(tmp_path, plan([entry, *groups, *machines], resources))
    assert time.perf_counter() - started < 20
    assert len([r for r in result.resources if r.type == "aws_instance"]) == count
    assert [n for n in result.notices if "references between instances" in n.message]


# --------------------------------------------------------------------------- command line and reports


def test_the_command_line_takes_a_plan(tmp_path: Path) -> None:
    runner = CliRunner()
    shown = runner.invoke(app, ["scan", str(SHOP), "--plan", str(PLAN)])
    assert shown.exit_code == 1 and "plan.json" in shown.stdout and "needs review: 0" in shown.stdout
    alone = runner.invoke(app, ["scan", str(PLAN)])
    assert alone.exit_code == 1 and "aws_instance.worker[1]" in alone.stdout
    baseline = tmp_path / "baseline.json"
    made = runner.invoke(app, ["baseline", "create", str(SHOP), "--plan", str(PLAN), "--output", str(baseline)])
    assert made.exit_code == 0
    again = runner.invoke(app, ["scan", str(SHOP), "--plan", str(PLAN), "--baseline", str(baseline)])
    assert again.exit_code == 0, again.stdout


@pytest.mark.parametrize("kind", ["a file", "a folder without Terraform files"])
def test_a_plan_needs_the_folder_of_its_module(tmp_path: Path, kind: str) -> None:
    target = MAIN if kind == "a file" else tmp_path
    result = CliRunner().invoke(app, ["scan", str(target), "--plan", str(PLAN)])
    assert result.exit_code == 2 and "--plan" in result.stderr


def test_reports_name_the_plan_only_when_there_is_one() -> None:
    assert build_report(_merged(), Config())["scan"]["plan"] == "plan.json"
    assert "plan" not in build_report(scan(SHOP, Config()), Config())["scan"]
    assert "plan.json" in render("html", _merged(), Config())


def test_a_plan_gives_the_same_result_with_worker_processes() -> None:
    one = build_report(scan(SHOP, Config(), plan=PLAN, jobs=1), Config())
    many = build_report(scan(SHOP, Config(), plan=PLAN, jobs=2), Config())
    for report in (one, many):
        report["scan"].pop("started_at"), report["scan"].pop("duration_s")
    assert one == many

"""Terraform behaviour that has no test elsewhere: exact references, unknown filters and keys, modules
without instances, the spelling of a module folder, `count` as a text, sizes and `setproduct`."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from configsentry import scan
from configsentry.config import Config
from configsentry.models import ScanResult, Unknown
from configsentry.parsers import terraform
from configsentry.parsers.tf_eval import evaluate_text

OPEN_SSH = """resource "aws_security_group" "x" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = CIDRS
  }
}
"""


def _scan(folder: Path, **files: str) -> ScanResult:
    for name, text in files.items():
        path = folder / name.replace("__", "/").replace("_tf", ".tf")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return scan(folder, Config(), strict=True)


def _ssh(result: ScanResult) -> list[tuple[str, str]]:
    return [(f.resource, f.status) for f in result.findings if f.rule_id == "CS-AWS-010"]


def _group(cidrs: str = '["0.0.0.0/0"]', more: str = "") -> str:
    return OPEN_SSH.replace("CIDRS", cidrs).replace('"x" {', '"x" {' + more)


def test_a_value_from_a_map_of_references_refers_to_its_own_resource_only(tmp_path: Path) -> None:
    text = """
locals {
  groups = { web = aws_security_group.web.id, db = aws_security_group.db.id }
}
resource "aws_security_group" "web" {}
resource "aws_security_group" "db" {}
resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  security_group_id = local.groups.web
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}
"""
    result = _scan(tmp_path, main_tf=text)
    rule = next(r for r in result.resources if r.address == "aws_security_group_rule.ssh")
    assert {target for path, target in rule.refs if path == "security_group_id"} == {"aws_security_group.web"}


def test_an_element_that_an_unknown_filter_may_leave_out_is_a_question(tmp_path: Path) -> None:
    text = 'variable "open" {}\n' + _group('[for c in ["0.0.0.0/0"] : c if var.open]')
    assert _ssh(_scan(tmp_path, main_tf=text)) == [("aws_security_group.x", "unknown")]


def test_an_element_that_a_known_filter_leaves_out_is_not_there(tmp_path: Path) -> None:
    text = _group('[for c in ["0.0.0.0/0", "10.0.0.0/8"] : c if c != "0.0.0.0/0"]')
    assert _ssh(_scan(tmp_path, main_tf=text)) == []


def test_an_object_with_a_key_that_is_not_known_keeps_the_other_keys() -> None:
    value = evaluate_text("{ (var.k) = 1, b = 2 }")
    assert isinstance(value, Unknown) and value.partial == {"b": 2}


@pytest.mark.parametrize(("count", "found"), [("0", []), ("1", [("module.net.aws_security_group.x", "fail")])])
def test_a_module_without_instances_is_not_scanned_on_its_own(tmp_path: Path, count: str, found: list[object]) -> None:
    call = f'module "net" {{\n  source = "./modules/net"\n  count  = {count}\n}}\n'
    assert _ssh(_scan(tmp_path, main_tf=call, modules__net__main_tf=_group())) == found


@pytest.mark.skipif(os.path.normcase("A") != "a", reason="only where file names ignore case (Windows)")
def test_a_module_folder_written_in_other_capitals_is_found(tmp_path: Path) -> None:
    call = 'module "net" {\n  source = "./Modules/NET"\n}\n'
    result = _scan(tmp_path, main_tf=call, modules__net__main_tf=_group())
    assert _ssh(result) == [("module.net.aws_security_group.x", "fail")] and not result.notices


@pytest.mark.parametrize(("count", "found"), [('"1"', 1), ('"0"', 0), ("true ? 1 : 0", 1)])
def test_count_written_as_a_text_is_a_number(tmp_path: Path, count: str, found: int) -> None:
    assert len(_ssh(_scan(tmp_path, main_tf=_group(more=f"\n  count = {count}")))) == found


def test_attributes_past_the_size_limit_count_as_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terraform, "MAX_SIZE", 0)
    result = _scan(tmp_path, main_tf=_group())
    assert ("aws_security_group.x", "fail") not in _ssh(result)
    assert [n for n in result.notices if "too large" in n.message]


@pytest.mark.parametrize(
    "expression",
    ["setproduct()", 'setproduct(["a"])', 'setproduct(["a"], var.x)', "setproduct(range(100), range(100), range(100))"],
)
def test_setproduct_that_cannot_be_worked_out_is_unknown(expression: str) -> None:
    assert isinstance(evaluate_text(expression), Unknown)


def test_setproduct_gives_every_combination_in_order() -> None:
    assert evaluate_text('setproduct(["a", "b"], [1, 2])') == [["a", 1], ["a", 2], ["b", 1], ["b", 2]]

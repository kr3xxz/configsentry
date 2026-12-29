"""Blocks of a planned resource: which one of the files each of them is, and which are only copies.

Terraform writes the blocks of a set (`ingress`, `route`, `inline_policy`) in an order of its own, and
the configuration part of a plan says nothing about `dynamic` blocks. After the first apply the
provider repeats inside a resource what other resources set.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from configsentry import scan
from configsentry.config import Config
from configsentry.models import Finding, ScanResult
from helpers import FIXTURES, line_of
from planfile import change, configured, const, plan, plan_of, ref, ssh

ANYWHERE = "0.0.0.0/0"
NO_OP = ("no-op",)


def _files(folder: Path, source: str) -> Path:
    infra = folder / "infra"
    infra.mkdir(exist_ok=True)
    (infra / "main.tf").write_text(source, encoding="utf-8")
    return infra


def _plan(folder: Path, document: dict[str, Any]) -> Path:
    path = folder / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _both(folder: Path, source: str, document: dict[str, Any]) -> ScanResult:
    return scan(_files(folder, source), Config(), strict=True, plan=_plan(folder, document))


def _alone(folder: Path, document: dict[str, Any]) -> ScanResult:
    return scan(_plan(folder, document), Config(), strict=True)


def _of(result: ScanResult, rule: str) -> list[Finding]:
    return [f for f in result.findings if f.rule_id == rule]


def _places(result: ScanResult) -> list[tuple[str, str, int, bool]]:
    found = [(f.rule_id, f.status, f.location.start_line, f.suppressed) for f in result.findings]
    return sorted(found)


def _port(port: int, cidrs: list[Any], **more: Any) -> dict[str, Any]:
    """An `ingress` block as the provider returns it."""
    return ssh(cidrs, from_port=port, to_port=port, **more)


def _port_config(port: int, cidrs: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {"from_port": const(port), "to_port": const(port), "protocol": const("tcp"), "cidr_blocks": cidrs, **more}


# --------------------------------------------------------------------------- the order of blocks

DATABASES = """
resource "aws_security_group" "g" {
  name = "g"
  ingress {
    from_port   = 3306
    to_port     = "3306"
    protocol    = "TCP"
    cidr_blocks = ["10.0.0.0/8"]
  }
  # configsentry:ignore CS-AWS-013 reason="accepted until the migration"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]
  }
}
"""


def _group_plan(blocks: list[dict[str, Any]], expression: Any, unknown: Any = None) -> dict[str, Any]:
    marks = {"id": True, **({"ingress": unknown} if unknown is not None else {})}
    return plan(
        [change("aws_security_group.g", {"name": "g", "ingress": blocks}, marks)],
        [configured("aws_security_group.g", {"name": const("g"), "ingress": expression})],
    )


def test_blocks_in_another_order_keep_their_lines_and_their_comments(tmp_path: Path) -> None:
    config = [_port_config(3306, const(["10.0.0.0/8"])), _port_config(5432, const(["10.0.0.0/8", ANYWHERE]))]
    document = _group_plan([_port(5432, [ANYWHERE, "10.0.0.0/8"]), _port(3306, ["10.0.0.0/8"])], config)
    result = _both(tmp_path, DATABASES, document)
    assert _places(result) == _places(scan(tmp_path / "infra", Config(), strict=True))
    (found,) = _of(result, "CS-AWS-013")
    assert found.suppressed and found.path.startswith("ingress[1].cidr_blocks"), "the place in the file"


def test_an_ignore_does_not_move_to_a_block_that_the_files_do_not_have(tmp_path: Path) -> None:
    """The plan opens 3306 as well: an older plan, or a value that was changed since."""
    document = _group_plan([_port(3306, [ANYWHERE]), _port(5432, ["10.0.0.0/8", ANYWHERE])], const(None))
    result = _both(tmp_path, DATABASES, document)
    ports = {f.evidence.count("5432") + f.message.count("5432") > 0: f.suppressed for f in _of(result, "CS-AWS-013")}
    assert ports == {True: True, False: False}


BASTION = """
resource "aws_eip" "bastion" {}

resource "aws_security_group" "g" {
  name = "g"
  ingress {
    description = "ssh from the bastion"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["${aws_eip.bastion.public_ip}/32"]
  }
  ingress {
    description = "https"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""


@pytest.mark.parametrize("written", ["as blocks", "as one expression"])
@pytest.mark.parametrize("whole", [True, False], ids=["the list is unknown", "one element is unknown"])
def test_an_unknown_value_belongs_to_its_own_block(tmp_path: Path, written: str, whole: bool) -> None:
    """HTTPS is open to everyone and SSH only to the bastion; Terraform writes HTTPS first."""
    office = _port(22, [None], description="ssh from the bastion")
    if whole:
        del office["cidr_blocks"]
    blocks = [_port(443, [ANYWHERE], description="https"), office]
    unknown = [{}, {"cidr_blocks": True if whole else [True]}]
    address = ref("aws_eip.bastion.public_ip", "aws_eip.bastion")
    as_blocks = [_port_config(22, address, description=const("ssh from the bastion"))]
    as_blocks += [_port_config(443, const([ANYWHERE]), description=const("https"))]
    document = _group_plan(blocks, as_blocks if written == "as blocks" else address, unknown)
    document["resource_changes"].append(change("aws_eip.bastion", {}, {"id": True, "public_ip": True}))
    document["configuration"]["root_module"]["resources"].append(configured("aws_eip.bastion"))
    for result in (_both(tmp_path, BASTION, document), _alone(tmp_path, document)):
        assert _of(result, "CS-AWS-010") == []


NETWORK = """
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_internet_gateway" "gw" { vpc_id = aws_vpc.main.id }
resource "aws_vpc_peering_connection" "p" {
  vpc_id      = aws_vpc.main.id
  peer_vpc_id = "vpc-1"
}
resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
ROUTES
}
resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}
resource "aws_security_group" "g" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "x" {
  ami                         = "ami-1"
  associate_public_ip_address = true
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.g.id]
}
"""
PEER = 'route {\n cidr_block = "10.9.0.0/16"\n vpc_peering_connection_id = aws_vpc_peering_connection.p.id\n }\n'
OUT = 'route {\n cidr_block = "0.0.0.0/0"\n gateway_id = aws_internet_gateway.gw.id\n }\n'


def _own(name: str) -> dict[str, Any]:
    return ref(f"{name}.id", name)


def _network_plan(routes: list[dict[str, Any]], unknown: list[Any], expressions: dict[str, Any]) -> dict[str, Any]:
    vpc = {"vpc_id": _own("aws_vpc.main")}
    group = {"ingress": [_port_config(22, const([ANYWHERE]))]}
    instance = {
        "ami": const("ami-1"),
        "associate_public_ip_address": const(True),
        "subnet_id": _own("aws_subnet.public"),
        "vpc_security_group_ids": _own("aws_security_group.g"),
    }
    link = {"subnet_id": _own("aws_subnet.public"), "route_table_id": _own("aws_route_table.public")}
    new, net = {"id": True}, {"id": True, "vpc_id": True}
    return plan(
        [
            change("aws_vpc.main", {"cidr_block": "10.0.0.0/16"}, new),
            change("aws_internet_gateway.gw", {}, net),
            change("aws_vpc_peering_connection.p", {"peer_vpc_id": "vpc-1"}, net),
            change("aws_subnet.public", {"cidr_block": "10.0.1.0/24"}, net),
            change("aws_route_table.public", {"route": routes}, {**net, "route": unknown}),
            change("aws_route_table_association.public", {}, {"id": True, "subnet_id": True, "route_table_id": True}),
            change("aws_security_group.g", {"ingress": [_port(22, [ANYWHERE])]}, new),
            change(
                "aws_instance.x",
                {"ami": "ami-1", "associate_public_ip_address": True},
                {"id": True, "subnet_id": True, "vpc_security_group_ids": True},
            ),
        ],
        [
            configured("aws_vpc.main", {"cidr_block": const("10.0.0.0/16")}),
            configured("aws_internet_gateway.gw", vpc),
            configured("aws_vpc_peering_connection.p", {**vpc, "peer_vpc_id": const("vpc-1")}),
            configured("aws_subnet.public", {**vpc, "cidr_block": const("10.0.1.0/24")}),
            configured("aws_route_table.public", {**vpc, **expressions}),
            configured("aws_route_table_association.public", link),
            configured("aws_security_group.g", group),
            configured("aws_instance.x", instance),
        ],
    )


def _exposure(result: ScanResult, address: str = "aws_instance.x") -> str:
    return next(r.exposure for r in result.risks if r.resource == address)


def _route(cidr: str, **more: Any) -> dict[str, Any]:
    empty = {"egress_only_gateway_id": "", "ipv6_cidr_block": "", "nat_gateway_id": "", "transit_gateway_id": ""}
    return {**empty, "cidr_block": cidr, **more}


OUT_FIRST = [_route(ANYWHERE, vpc_peering_connection_id=""), _route("10.9.0.0/16", gateway_id="")]
OUT_FIRST_UNKNOWN = [{"gateway_id": True}, {"vpc_peering_connection_id": True}]
AS_BLOCKS = [
    {"cidr_block": const("10.9.0.0/16"), "vpc_peering_connection_id": _own("aws_vpc_peering_connection.p")},
    {"cidr_block": const(ANYWHERE), "gateway_id": _own("aws_internet_gateway.gw")},
]
BOTH_GATEWAYS = ref(
    "aws_vpc_peering_connection.p.id",
    "aws_vpc_peering_connection.p",
    "aws_internet_gateway.gw.id",
    "aws_internet_gateway.gw",
)


@pytest.mark.parametrize(
    ("expression", "alone"), [(AS_BLOCKS, "internet"), (BOTH_GATEWAYS, "unknown")], ids=["blocks", "one expression"]
)
def test_a_gateway_belongs_to_its_own_route(tmp_path: Path, expression: Any, alone: str) -> None:
    document = _network_plan(OUT_FIRST, OUT_FIRST_UNKNOWN, {"route": expression})
    source = NETWORK.replace("ROUTES", PEER + OUT)
    assert _exposure(scan(_files(tmp_path, source), Config())) == "internet"
    assert _exposure(_both(tmp_path, source, document)) == "internet"
    assert _exposure(_alone(tmp_path, document)) == alone, "one expression names two gateways: which one is not said"


def test_one_expression_that_names_one_resource_says_what_the_unknown_is(tmp_path: Path) -> None:
    gateway = {"route": _own("aws_internet_gateway.gw")}
    document = _network_plan(OUT_FIRST[:1], OUT_FIRST_UNKNOWN[:1], gateway)
    assert _exposure(_alone(tmp_path, document)) == "internet"


@pytest.mark.parametrize("other", ["local.gateway", "data.aws_vpn_gateway.old.id", "module.net.gateway"])
def test_one_expression_with_an_unclear_part_says_nothing_about_the_unknown(tmp_path: Path, other: str) -> None:
    names = ref("aws_internet_gateway.gw.id", "aws_internet_gateway.gw", other)
    document = _network_plan(OUT_FIRST[:1], OUT_FIRST_UNKNOWN[:1], {"route": names})
    assert _exposure(_alone(tmp_path, document)) == "unknown"


def test_an_unknown_element_of_a_list_is_filled_with_the_one_that_is_missing(tmp_path: Path) -> None:
    """Terraform sorts the elements of a set too: here the known one comes first."""
    source = BASTION.replace('["${aws_eip.bastion.public_ip}/32"]', '["${aws_eip.bastion.public_ip}/32", "10.0.0.0/8"]')
    address = ref("aws_eip.bastion.public_ip", "aws_eip.bastion")
    blocks = [_port(443, [ANYWHERE], description="https")]
    blocks += [_port(22, ["10.0.0.0/8", None], description="ssh from the bastion")]
    document = _group_plan(blocks, address, [{}, {"cidr_blocks": [False, True]}])
    result = _both(tmp_path, source, document)
    group = next(r for r in result.resources if r.address == "aws_security_group.g")
    by_port = {block["from_port"]: block["cidr_blocks"] for block in group.attributes["ingress"]}
    unknown, known = by_port[22]  # in the order of the files
    assert known == "10.0.0.0/8" and "aws_eip.bastion" in unknown.reason


REPEATED = """
data "aws_ssm_parameter" "ports" { name = "/ports" }

resource "aws_security_group" "g" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  dynamic "ingress" { # opened by the list
    for_each = split(",", data.aws_ssm_parameter.ports.value)
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
"""


def test_planned_blocks_of_a_dynamic_block_point_at_it(tmp_path: Path) -> None:
    blocks = [_port(port, [ANYWHERE]) for port in (22, 443, 3389)]
    document = _group_plan(blocks, [_port_config(443, const([ANYWHERE]))])
    result = _both(tmp_path, REPEATED, document)
    infra = tmp_path / "infra" / "main.tf"
    first, last = line_of(infra, "dynamic"), line_of(infra, "from_port   = ingress.value") + 3
    for rule in ("CS-AWS-010", "CS-AWS-011"):
        (found,) = _of(result, rule)
        assert found.status == "fail" and first <= found.location.start_line <= last, rule


def test_a_dynamic_block_that_the_plan_leaves_out_is_not_there(tmp_path: Path) -> None:
    document = _group_plan([_port(443, [ANYWHERE])], [_port_config(443, const([ANYWHERE]))])
    result = _both(tmp_path, REPEATED, document)
    assert _of(result, "CS-AWS-010") == [] and result.needs_review == []


def _blocks_reversed(value: Any, marks: Any) -> tuple[Any, Any]:
    """The same values with every list of blocks in the opposite order."""
    if isinstance(value, dict):
        parts = {
            key: _blocks_reversed(item, marks.get(key) if isinstance(marks, dict) else None)
            for key, item in value.items()
        }
        changed = (
            {**marks, **{key: part[1] for key, part in parts.items() if key in marks}}
            if isinstance(marks, dict)
            else marks
        )
        return {key: part[0] for key, part in parts.items()}, changed
    if isinstance(value, list) and value:
        each = marks if isinstance(marks, list) and len(marks) == len(value) else [marks] * len(value)
        pairs = [_blocks_reversed(item, mark) for item, mark in zip(value, each, strict=True)]
        pairs.reverse()
        return [pair[0] for pair in pairs], [pair[1] for pair in pairs] if isinstance(marks, list) else marks
    return value, marks


ROOTS = sorted({p.parent for p in (FIXTURES / "terraform").rglob("*.tf") if "modules" not in p.parts})


@pytest.mark.parametrize("nested", [True, False], ids=["blocks", "one expression"])
def test_the_order_of_sets_changes_nothing(tmp_path: Path, nested: bool) -> None:
    """Every Terraform example, with a plan that knows the same and turns every list around."""
    checked = 0
    for folder in ROOTS:
        files = scan(folder, Config(), strict=True)
        document = plan_of([r for r in files.resources if r.root == "."])
        for entry in document["resource_changes"]:
            after, marks = _blocks_reversed(entry["change"]["after"], entry["change"]["after_unknown"])
            entry["change"] |= {"after": after, "after_unknown": marks}
        if not nested:
            _as_one_expression(document)
        result = scan(folder, Config(), strict=True, plan=_plan(tmp_path, document))
        assert _places(result) == _places(files), folder.relative_to(FIXTURES).as_posix()
        checked += len(files.findings)
    assert checked > 300


def _as_one_expression(document: dict[str, Any]) -> None:
    """Blocks as Terraform writes them for providers that treat them as attributes."""

    def names(value: Any) -> list[str]:
        if isinstance(value, dict) and "references" in value:
            return list(value["references"])
        members = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
        return [name for member in members for name in names(member)]

    for entry in document["configuration"]["root_module"]["resources"]:
        for name, expression in entry["expressions"].items():
            if isinstance(expression, list):
                entry["expressions"][name] = ref(*dict.fromkeys(names(expression)))

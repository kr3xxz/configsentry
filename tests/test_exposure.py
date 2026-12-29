"""Whether an AWS resource can be reached from the internet: small networks with the answer worked out by hand."""

from __future__ import annotations

from pathlib import Path

import pytest

from configsentry import Config, scan
from configsentry.models import ResourceRisk, ScanResult
from helpers import answer, write

INTERNET, INTERNAL, UNKNOWN = "internet", "internal", "unknown"


def group(name: str, source: str, protocol: str = "tcp", ports: str = "from_port = 22\n    to_port = 22") -> str:
    attribute = "ipv6_cidr_blocks" if ":" in source else "cidr_blocks"
    return f"""
resource "aws_security_group" "{name}" {{
  name = "{name}"
  ingress {{
    {ports}
    protocol = "{protocol}"
    {attribute} = [{source if "." in source and source[0].isalpha() else f'"{source}"'}]
  }}
}}
"""


NET = """
variable "any" {}
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_internet_gateway" "gw" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "public" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "private" { vpc_id = aws_vpc.main.id }
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.gw.id
  }
  route {
    ipv6_cidr_block = "::/0"
    gateway_id      = aws_internet_gateway.gw.id
  }
}
resource "aws_route_table" "private" { vpc_id = aws_vpc.main.id }
resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}
resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}
"""
GROUPS = group("open", "0.0.0.0/0") + group("open_six", "::/0") + group("closed", "10.0.0.0/8")


def _scan(folder: Path, text: str) -> ScanResult:
    return scan(write(folder, text), Config())


def _risk(result: ScanResult, resource: str) -> ResourceRisk:
    (found,) = [risk for risk in result.risks if risk.resource_id == resource]
    return found


# --------------------------------------------------------------------------- the route of the subnet

ROUTED = """
resource "aws_subnet" "s" { vpc_id = aws_vpc.main.id }
resource "aws_instance" "x" {
  associate_public_ip_address = true
  subnet_id                   = aws_subnet.s.id
  vpc_security_group_ids      = [aws_security_group.open.id]
}
"""
OWN_TABLE = """
resource "aws_route_table_association" "s" {
  subnet_id      = aws_subnet.s.id
  route_table_id = aws_route_table.t.id
}
"""


def _table(route: str) -> str:
    return OWN_TABLE + f'resource "aws_route_table" "t" {{\n  vpc_id = aws_vpc.main.id\n  {route}\n}}\n'


def _default_route(target: str) -> str:
    return f'route {{\n    cidr_block = "0.0.0.0/0"\n    {target}\n  }}'


MAIN_TABLE_ROUTE = """
resource "aws_route" "out" {
  route_table_id         = aws_vpc.main.main_route_table_id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.gw.id
}
"""
ROUTES = {
    "internet gateway": (_table(_default_route("gateway_id = aws_internet_gateway.gw.id")), INTERNET),
    "gateway from a variable": (_table(_default_route("gateway_id = var.any")), UNKNOWN),
    "gateway of a remote module": (
        'module "vpc" { source = "terraform-aws-modules/vpc/aws" }\n'
        + _table(_default_route("gateway_id = module.vpc.igw_id")),
        UNKNOWN,
    ),
    "gateway that is looked up": (
        'data "aws_internet_gateway" "d" {}\n' + _table(_default_route("gateway_id = data.aws_internet_gateway.d.id")),
        INTERNET,
    ),
    "a choice between two internet gateways": (
        _table(_default_route('gateway_id = var.any ? aws_internet_gateway.gw.id : "igw-0123456789abcdef0"')),
        INTERNET,
    ),
    "an internet gateway or none": (
        _table(_default_route("gateway_id = var.any ? aws_internet_gateway.gw.id : null")),
        UNKNOWN,
    ),
    "NAT gateway": (_table(_default_route('nat_gateway_id = "nat-0123456789abcdef0"')), INTERNAL),
    "NAT gateway from a variable": (_table(_default_route("nat_gateway_id = var.any")), INTERNAL),
    "private gateway": (
        'resource "aws_vpn_gateway" "v" { vpc_id = aws_vpc.main.id }\n'
        + _table(_default_route("gateway_id = aws_vpn_gateway.v.id")),
        INTERNAL,
    ),
    "destination from a variable": (
        _table("route {\n    cidr_block = var.any\n    gateway_id = aws_internet_gateway.gw.id\n  }"),
        UNKNOWN,
    ),
    "destination that is another network": (
        _table('route {\n    cidr_block = "192.0.2.0/24"\n    gateway_id = aws_internet_gateway.gw.id\n  }'),
        INTERNAL,
    ),
    "routes from a variable": (
        _table(
            'dynamic "route" {\n    for_each = var.any\n    content {\n      cidr_block = route.value.cidr\n'
            "      gateway_id = route.value.gateway\n    }\n  }"
        ),
        UNKNOWN,
    ),
    "a route that may not be there": (
        _table(
            'dynamic "route" {\n    for_each = var.any\n    content {\n      cidr_block = "0.0.0.0/0"\n'
            "      gateway_id = aws_internet_gateway.gw.id\n    }\n  }"
        ),
        UNKNOWN,
    ),
    "all routes from a variable": (_table("route = var.any"), UNKNOWN),
    "a route of its own": (
        _table("")
        + 'resource "aws_route" "out" {\n  route_table_id = aws_route_table.t.id\n'
        + '  destination_cidr_block = "0.0.0.0/0"\n  gateway_id = aws_internet_gateway.gw.id\n}\n',
        INTERNET,
    ),
    "a table from a variable": (
        'resource "aws_route_table_association" "s" {\n  subnet_id = aws_subnet.s.id\n  route_table_id = var.any\n}\n'
        'resource "aws_default_route_table" "d" {\n'
        "  default_route_table_id = aws_vpc.main.default_route_table_id\n}\n",
        UNKNOWN,
    ),
    "the main table": (MAIN_TABLE_ROUTE, INTERNET),
    "the default table": (
        MAIN_TABLE_ROUTE.replace("main_route_table_id", "default_route_table_id")
        + 'resource "aws_default_route_table" "d" {\n'
        "  default_route_table_id = aws_vpc.main.default_route_table_id\n}\n",
        INTERNET,
    ),
    "a main table without a route": (
        'resource "aws_default_route_table" "d" {\n  default_route_table_id = aws_vpc.main.default_route_table_id\n}\n',
        INTERNAL,
    ),
    "no table in the files": ("", INTERNET),
}


@pytest.mark.parametrize(("text", "expected"), ROUTES.values(), ids=list(ROUTES))
def test_the_route_of_the_subnet_decides(tmp_path: Path, text: str, expected: str) -> None:
    result = _scan(tmp_path, NET + GROUPS + ROUTED + text)
    risk = _risk(result, "aws_instance.x")
    assert risk.exposure == expected, risk.exposure_path
    assert answer(result, "CS-AWS-033") == "fail", "a public address and an open group, whatever the route"
    (finding,) = [f for f in result.findings if f.rule_id == "CS-AWS-033"]
    assert ("is reachable from the internet" in finding.message) == (expected == INTERNET), finding.message


def test_a_known_route_is_named(tmp_path: Path) -> None:
    risk = _risk(_scan(tmp_path, NET + GROUPS + ROUTED + MAIN_TABLE_ROUTE), "aws_instance.x")
    assert risk.exposure_path.endswith("<- aws_subnet.s (route to aws_internet_gateway.gw)")


# --------------------------------------------------------------------------- the address and the groups


def _instance(settings: str, more: str = "") -> str:
    return f'resource "aws_instance" "x" {{\n  {settings}\n}}\n{more}'


def _public(groups: str, more: str = "") -> str:
    return _instance(
        f"associate_public_ip_address = true\n  subnet_id = aws_subnet.public.id\n  vpc_security_group_ids = {groups}",
        more,
    )


IN_PUBLIC = "subnet_id = aws_subnet.public.id\n  vpc_security_group_ids = [aws_security_group.open.id]"
INTERFACE = """
resource "aws_network_interface" "n" {
  subnet_id       = aws_subnet.public.id
  security_groups = [aws_security_group.open.id]
}
"""
INTERFACE_ADDRESS = 'resource "aws_eip" "e" { network_interface = aws_network_interface.n.id }\n'
CLOSED_INSTANCE = (
    "subnet_id = aws_subnet.private.id\n  associate_public_ip_address = false\n"
    "  vpc_security_group_ids = [aws_security_group.closed.id]"
)
TEMPLATE = """
resource "aws_launch_template" "t" {
  name = "web"
  network_interfaces {
    associate_public_ip_address = true
    subnet_id                   = aws_subnet.public.id
    security_groups             = [aws_security_group.open.id]
  }
}
"""
BY_TEMPLATE = "launch_template {\n    id = aws_launch_template.t.id\n  }"
SIX = "vpc_security_group_ids = [aws_security_group.open_six.id]"

INSTANCES = {
    "Elastic IP on the primary interface": (
        _instance(
            IN_PUBLIC, 'resource "aws_eip" "e" { network_interface = aws_instance.x.primary_network_interface_id }'
        ),
        INTERNET,
        "fail",
    ),
    "Elastic IP associated with the primary interface": (
        _instance(
            IN_PUBLIC,
            'resource "aws_eip" "e" {}\nresource "aws_eip_association" "a" {\n  allocation_id = aws_eip.e.id\n'
            "  network_interface_id = aws_instance.x.primary_network_interface_id\n}\n",
        ),
        INTERNET,
        "fail",
    ),
    "Elastic IP beside an unknown flag": (
        _instance(
            f"associate_public_ip_address = var.any\n  {IN_PUBLIC}",
            'resource "aws_eip" "e" { instance = aws_instance.x.id }',
        ),
        INTERNET,
        "fail",
    ),
    "a default subnet assigns addresses": (
        _instance(
            "subnet_id = aws_default_subnet.d.id\n  vpc_security_group_ids = [aws_security_group.open.id]",
            'resource "aws_default_subnet" "d" { availability_zone = "eu-west-1a" }',
        ),
        INTERNET,
        "fail",
    ),
    "a default subnet that does not": (
        _instance(
            "subnet_id = aws_default_subnet.d.id\n  vpc_security_group_ids = [aws_security_group.open.id]",
            'resource "aws_default_subnet" "d" {\n  availability_zone = "eu-west-1a"\n'
            "  map_public_ip_on_launch = false\n}",
        ),
        INTERNAL,
        "nothing",
    ),
    "an interface of its own": (
        _instance(
            "network_interface {\n    network_interface_id = aws_network_interface.n.id\n    device_index = 0\n  }",
            INTERFACE + INTERFACE_ADDRESS,
        ),
        INTERNET,
        "fail",
    ),
    "an interface of its own, newer spelling": (
        _instance(
            "primary_network_interface {\n    network_interface_id = aws_network_interface.n.id\n  }",
            INTERFACE + INTERFACE_ADDRESS,
        ),
        INTERNET,
        "fail",
    ),
    "an interface gets no address by itself": (
        _instance(
            "network_interface {\n    network_interface_id = aws_network_interface.n.id\n    device_index = 0\n  }",
            INTERFACE.replace("aws_subnet.public.id", "aws_subnet.mapped.id")
            + 'resource "aws_subnet" "mapped" { map_public_ip_on_launch = true }',
        ),
        INTERNAL,
        "nothing",
    ),
    "an interface that is not in the files": (
        _instance("network_interface {\n    network_interface_id = var.any\n    device_index = 0\n  }"),
        UNKNOWN,
        "nothing",
    ),
    "a second interface that is attached": (
        _instance(
            CLOSED_INSTANCE,
            INTERFACE
            + INTERFACE_ADDRESS
            + 'resource "aws_network_interface_attachment" "a" {\n  instance_id = aws_instance.x.id\n'
            "  network_interface_id = aws_network_interface.n.id\n  device_index = 1\n}\n",
        ),
        INTERNET,
        "fail",
    ),
    "a second interface that attaches itself": (
        _instance(
            CLOSED_INSTANCE,
            INTERFACE.replace(
                "aws_security_group.open.id]",
                "aws_security_group.open.id]\n  attachment {\n    instance = aws_instance.x.id\n"
                "    device_index = 1\n  }",
            )
            + INTERFACE_ADDRESS,
        ),
        INTERNET,
        "fail",
    ),
    "a group attached to the primary interface": (
        _public(
            "[aws_security_group.closed.id]",
            'resource "aws_network_interface_sg_attachment" "a" {\n  security_group_id = aws_security_group.open.id\n'
            "  network_interface_id = aws_instance.x.primary_network_interface_id\n}\n",
        ),
        INTERNET,
        "fail",
    ),
    "all from the launch template": (_instance(BY_TEMPLATE, TEMPLATE), INTERNET, "fail"),
    "the launch template by name": (
        _instance('launch_template {\n    name = "web"\n  }', TEMPLATE),
        INTERNET,
        "fail",
    ),
    "the instance refuses the address of the template": (
        _instance(f"associate_public_ip_address = false\n  {BY_TEMPLATE}", TEMPLATE),
        INTERNAL,
        "nothing",
    ),
    "the groups of the instance replace those of the template": (
        _public(
            f"[aws_security_group.closed.id]\n  {BY_TEMPLATE}",
            'resource "aws_launch_template" "t" { vpc_security_group_ids = [aws_security_group.open.id] }',
        ),
        INTERNAL,
        "nothing",
    ),
    "a launch template from a variable": (
        _instance("launch_template {\n    id = var.any\n  }"),
        UNKNOWN,
        "nothing",
    ),
    "IPv6 address from the subnet": (
        _instance(
            f"subnet_id = aws_subnet.six.id\n  {SIX}",
            'resource "aws_subnet" "six" {\n  vpc_id = aws_vpc.main.id\n  assign_ipv6_address_on_creation = true\n}\n'
            'resource "aws_route_table_association" "six" {\n  subnet_id = aws_subnet.six.id\n'
            "  route_table_id = aws_route_table.public.id\n}\n",
        ),
        INTERNET,
        "fail",
    ),
    "one IPv6 address, no public IPv4 address": (
        _instance(
            "subnet_id = aws_subnet.public.id\n  ipv6_address_count = 1\n"
            f"  associate_public_ip_address = false\n  {SIX}"
        ),
        INTERNET,
        "fail",
    ),
    "a chosen IPv6 address": (
        _instance(f'subnet_id = aws_subnet.public.id\n  ipv6_addresses = ["2001:db8:1234:1a00::10"]\n  {SIX}'),
        INTERNET,
        "fail",
    ),
    "IPv6 out only": (
        _instance(
            f"subnet_id = aws_subnet.six.id\n  ipv6_address_count = 1\n  {SIX}",
            'resource "aws_egress_only_internet_gateway" "e" { vpc_id = aws_vpc.main.id }\n'
            'resource "aws_subnet" "six" { vpc_id = aws_vpc.main.id }\n'
            'resource "aws_route_table" "six" {\n  route {\n    ipv6_cidr_block = "::/0"\n'
            "    egress_only_gateway_id = aws_egress_only_internet_gateway.e.id\n  }\n"
            '  route {\n    cidr_block = "0.0.0.0/0"\n    gateway_id = aws_internet_gateway.gw.id\n  }\n}\n'
            'resource "aws_route_table_association" "six" {\n  subnet_id = aws_subnet.six.id\n'
            "  route_table_id = aws_route_table.six.id\n}\n",
        ),
        INTERNAL,
        "fail",
    ),
    "a group for IPv6 and an address of IPv4": (_public("[aws_security_group.open_six.id]"), INTERNAL, "nothing"),
    "a group for IPv4 and an address of IPv6": (
        _instance(f"ipv6_address_count = 1\n  associate_public_ip_address = false\n  {IN_PUBLIC}"),
        INTERNAL,
        "nothing",
    ),
    "only ping": (
        _public("[aws_security_group.ping.id]", group("ping", "0.0.0.0/0", "icmp", "from_port = -1\n    to_port = -1")),
        INTERNAL,
        "nothing",
    ),
    "a closed group and one from a variable": (
        _public("[aws_security_group.closed.id, var.any]"),
        UNKNOWN,
        "unknown",
    ),
    "a closed group and one by its id": (
        _public('[aws_security_group.closed.id, "sg-0123456789abcdef0"]'),
        UNKNOWN,
        "unknown",
    ),
    "a closed group and one of a remote module": (
        _public(
            "[aws_security_group.closed.id, module.web.security_group_id]",
            'module "web" { source = "terraform-aws-modules/security-group/aws" }',
        ),
        UNKNOWN,
        "unknown",
    ),
    "a closed group and one that is looked up": (
        _public("[aws_security_group.closed.id, data.aws_security_group.d.id]", 'data "aws_security_group" "d" {}'),
        UNKNOWN,
        "unknown",
    ),
    "all groups from a variable": (_public("var.any"), UNKNOWN, "unknown"),
    "an open group and one from a variable": (_public("[aws_security_group.open.id, var.any]"), INTERNET, "fail"),
    "groups that are joined with a variable": (
        _public("concat([aws_security_group.open.id], var.any)"),
        INTERNET,
        "fail",
    ),
    "a closed group joined with a variable": (
        _public("concat([aws_security_group.closed.id], var.any)"),
        UNKNOWN,
        "unknown",
    ),
    "a group by its name": (
        _instance(
            'associate_public_ip_address = true\n  subnet_id = aws_subnet.public.id\n  security_groups = ["open"]'
        ),
        INTERNET,
        "fail",
    ),
    "an open or a closed group": (
        _public("[var.any ? aws_security_group.open.id : aws_security_group.closed.id]"),
        UNKNOWN,
        "unknown",
    ),
    "one of two open groups": (
        _public("[var.any ? aws_security_group.open.id : aws_security_group.also.id]", group("also", "0.0.0.0/0")),
        INTERNET,
        "fail",
    ),
    "one of two closed groups": (
        _public("[var.any ? aws_security_group.closed.id : aws_security_group.also.id]", group("also", "10.1.0.0/16")),
        INTERNAL,
        "nothing",
    ),
    "a source from a variable": (
        _public("[aws_security_group.asked.id]", group("asked", "var.any")),
        UNKNOWN,
        "unknown",
    ),
    "no group at all": (
        _instance("associate_public_ip_address = true\n  subnet_id = aws_subnet.public.id"),
        UNKNOWN,
        "nothing",
    ),
    "nothing said about an address": (
        _instance("vpc_security_group_ids = [aws_security_group.open.id]"),
        UNKNOWN,
        "nothing",
    ),
    "one of two subnets": (
        _instance(
            "associate_public_ip_address = true\n  vpc_security_group_ids = [aws_security_group.open.id]\n"
            "  subnet_id = var.any ? aws_subnet.public.id : aws_subnet.private.id"
        ),
        UNKNOWN,
        "fail",
    ),
}


@pytest.mark.parametrize(("text", "expected", "finding"), INSTANCES.values(), ids=list(INSTANCES))
def test_the_address_and_the_groups_of_an_instance(tmp_path: Path, text: str, expected: str, finding: str) -> None:
    result = _scan(tmp_path, NET + GROUPS + text)
    risk = _risk(result, "aws_instance.x")
    assert risk.exposure == expected, risk.exposure_path
    assert risk.exposure_path.startswith("aws_instance.x")
    assert answer(result, "CS-AWS-033") == finding


def test_the_path_names_the_interface_and_the_template(tmp_path: Path) -> None:
    text = _instance(
        "network_interface {\n    network_interface_id = aws_network_interface.n.id\n    device_index = 0\n  }",
        INTERFACE + INTERFACE_ADDRESS,
    )
    path = _risk(_scan(tmp_path / "a", NET + GROUPS + text), "aws_instance.x").exposure_path
    assert path == (
        "aws_instance.x (Elastic IP aws_eip.e on aws_network_interface.n) <- aws_security_group.open "
        "(0.0.0.0/0 on tcp 22) <- aws_subnet.public (route to aws_internet_gateway.gw)"
    )
    text = _instance(BY_TEMPLATE, TEMPLATE)
    path = _risk(_scan(tmp_path / "b", NET + GROUPS + text), "aws_instance.x").exposure_path
    assert path.startswith("aws_instance.x (associate_public_ip_address = true in aws_launch_template.t) <- ")


# --------------------------------------------------------------------------- databases

AURORA = """
resource "aws_rds_cluster" "c" {
  cluster_identifier     = "shop"
  engine                 = "aurora-postgresql"
  vpc_security_group_ids = [aws_security_group.%s.id]
}
resource "aws_rds_cluster_instance" "i" {
  cluster_identifier  = %s
  publicly_accessible = %s
}
"""


def _database(settings: str, more: str = "") -> str:
    return f'resource "aws_db_instance" "d" {{\n  engine = "postgres"\n  {settings}\n}}\n{more}'


PUBLIC_DATABASE = "publicly_accessible = true\n  vpc_security_group_ids = [aws_security_group.open.id]"
SUBNETS = """
resource "aws_db_subnet_group" "g" {
  name       = "g"
  subnet_ids = [aws_subnet.private.id%s]
}
"""
DATABASES = {
    "Aurora, public and open": (
        AURORA % ("open", "aws_rds_cluster.c.id", "true"),
        {"aws_rds_cluster_instance.i": INTERNET, "aws_rds_cluster.c": INTERNET},
        "aws_rds_cluster.c",
    ),
    "Aurora, the cluster by its name": (
        AURORA % ("open", '"shop"', "true"),
        {"aws_rds_cluster_instance.i": INTERNET, "aws_rds_cluster.c": INTERNET},
        "aws_rds_cluster.c",
    ),
    "Aurora, public and closed": (
        AURORA % ("closed", "aws_rds_cluster.c.id", "true"),
        {"aws_rds_cluster_instance.i": INTERNAL, "aws_rds_cluster.c": INTERNAL},
        "",
    ),
    "Aurora, not public": (
        AURORA % ("open", "aws_rds_cluster.c.id", "false"),
        {"aws_rds_cluster_instance.i": INTERNAL, "aws_rds_cluster.c": INTERNAL},
        "",
    ),
    "Aurora, perhaps public": (
        AURORA % ("open", "aws_rds_cluster.c.id", "var.any"),
        {"aws_rds_cluster_instance.i": UNKNOWN, "aws_rds_cluster.c": UNKNOWN},
        "",
    ),
    "Aurora, a cluster that is not in the files": (
        AURORA % ("open", "var.any", "true"),
        {"aws_rds_cluster_instance.i": UNKNOWN},
        "",
    ),
    "a closed group and one from a variable": (
        _database("publicly_accessible = true\n  vpc_security_group_ids = [aws_security_group.closed.id, var.any]"),
        {"aws_db_instance.d": UNKNOWN},
        "",
    ),
    "Redshift without the flag, closed": (
        'resource "aws_redshift_cluster" "r" { vpc_security_group_ids = [aws_security_group.closed.id] }',
        {"aws_redshift_cluster.r": INTERNAL},
        "",
    ),
    "Redshift without the flag, open": (
        'resource "aws_redshift_cluster" "r" { vpc_security_group_ids = [aws_security_group.open.id] }',
        {"aws_redshift_cluster.r": UNKNOWN},
        "",
    ),
    "in private subnets only": (
        _database(f"{PUBLIC_DATABASE}\n  db_subnet_group_name = aws_db_subnet_group.g.name", SUBNETS % ""),
        {"aws_db_instance.d": INTERNAL},
        "",
    ),
    "in a private and a public subnet": (
        _database(
            f"{PUBLIC_DATABASE}\n  db_subnet_group_name = aws_db_subnet_group.g.name",
            SUBNETS % ", aws_subnet.public.id",
        ),
        {"aws_db_instance.d": INTERNET},
        "aws_db_instance.d",
    ),
    "in subnets of which one is not known": (
        _database(f"{PUBLIC_DATABASE}\n  db_subnet_group_name = aws_db_subnet_group.g.name", SUBNETS % ", var.any"),
        {"aws_db_instance.d": INTERNET},
        "aws_db_instance.d",
    ),
    "a group for IPv6 only": (
        _database("publicly_accessible = true\n  vpc_security_group_ids = [aws_security_group.open_six.id]"),
        {"aws_db_instance.d": INTERNAL},
        "",
    ),
    "a group for IPv6 and a dual-stack database": (
        _database(
            'publicly_accessible = true\n  network_type = "DUAL"\n'
            "  vpc_security_group_ids = [aws_security_group.open_six.id]"
        ),
        {"aws_db_instance.d": INTERNET},
        "aws_db_instance.d",
    ),
}


@pytest.mark.parametrize(("text", "expected", "combined"), DATABASES.values(), ids=list(DATABASES))
def test_the_exposure_of_a_database(tmp_path: Path, text: str, expected: dict[str, str], combined: str) -> None:
    result = _scan(tmp_path, NET + GROUPS + text)
    found = {name: _risk(result, name) for name in expected}
    assert {name: risk.exposure for name, risk in found.items()} == expected, found
    reported = [f.resource_id for f in result.findings if f.rule_id == "CS-RISK-004"]
    assert reported == ([combined] if combined else [])


# --------------------------------------------------------------------------- load balancers

LISTENER = """
resource "aws_lb_target_group" "t" {}
resource "aws_lb_listener" "l" {
  load_balancer_arn = aws_lb.b.arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.t.arn
  }
}
"""
TARGET = """
resource "aws_lb_target_group_attachment" "a" {
  target_group_arn = aws_lb_target_group.t.arn
  target_id        = %s
}
"""
HIDDEN = _instance(CLOSED_INSTANCE)
SCALING = 'resource "aws_autoscaling_group" "g" {\n  name = "fleet"\n  %s\n}\n'


def _balancer(settings: str = "", name: str = "b") -> str:
    return f'resource "aws_lb" "{name}" {{\n  {settings}\n}}\n'


SECOND_BALANCER = (
    _balancer('load_balancer_type = "network"', "front")
    + 'resource "aws_lb_target_group" "front" { target_type = "alb" }\n'
    + LISTENER.replace('"aws_lb_target_group" "t" {}', '"aws_lb_target_group" "unused" {}')
    .replace('"l"', '"front"')
    .replace("aws_lb.b.arn", "aws_lb.front.arn")
    .replace("aws_lb_target_group.t.arn", "aws_lb_target_group.front.arn")
    + 'resource "aws_lb_target_group_attachment" "front" {\n  target_group_arn = aws_lb_target_group.front.arn\n'
    "  target_id = aws_lb.b.arn\n}\n"
)
CLASSIC = 'resource "aws_elb" "e" { name = "classic" }\n'
BEHIND_BALANCERS = {
    "an instance": (_balancer() + LISTENER + TARGET % "aws_instance.x.id" + HIDDEN, {"aws_instance.x": INTERNET}),
    "a scheme that is not known": (
        _balancer("internal = var.any") + LISTENER + TARGET % "aws_instance.x.id" + HIDDEN,
        {"aws_instance.x": UNKNOWN, "aws_lb.b": UNKNOWN, "aws_lb_listener.l": UNKNOWN},
    ),
    "a function": (
        _balancer()
        + LISTENER
        + TARGET % "aws_lambda_function.f.arn"
        + 'resource "aws_lambda_function" "f" { function_name = "f" }\n',
        {"aws_lambda_function.f": INTERNET},
    ),
    "a scaling group that is attached": (
        _balancer()
        + LISTENER
        + SCALING % ""
        + 'resource "aws_autoscaling_attachment" "a" {\n  autoscaling_group_name = aws_autoscaling_group.g.id\n'
        "  lb_target_group_arn = aws_lb_target_group.t.arn\n}\n",
        {"aws_autoscaling_group.g": INTERNET},
    ),
    "a scaling group that is attached by its name": (
        _balancer()
        + LISTENER
        + SCALING % ""
        + 'resource "aws_autoscaling_attachment" "a" {\n  autoscaling_group_name = "fleet"\n'
        "  alb_target_group_arn = aws_lb_target_group.t.arn\n}\n",
        {"aws_autoscaling_group.g": INTERNET},
    ),
    "a scaling group and a traffic source": (
        _balancer() + LISTENER + SCALING % "" + 'resource "aws_autoscaling_traffic_source_attachment" "a" {\n'
        "  autoscaling_group_name = aws_autoscaling_group.g.id\n  traffic_source {\n"
        '    identifier = aws_lb_target_group.t.arn\n    type = "elbv2"\n  }\n}\n',
        {"aws_autoscaling_group.g": INTERNET},
    ),
    "a balancer behind a balancer": (
        _balancer("internal = true") + LISTENER + TARGET % "aws_instance.x.id" + HIDDEN + SECOND_BALANCER,
        {"aws_instance.x": INTERNET, "aws_lb.b": INTERNET, "aws_lb.front": INTERNET},
    ),
    "balancers in a ring": (
        _balancer("internal = true")
        + LISTENER
        + TARGET % "aws_lb.front.arn"
        + SECOND_BALANCER.replace('load_balancer_type = "network"', "internal = true"),
        {"aws_lb.b": INTERNAL, "aws_lb.front": INTERNAL},
    ),
    "a gateway load balancer": (
        _balancer('load_balancer_type = "gateway"') + LISTENER + TARGET % "aws_instance.x.id" + HIDDEN,
        {"aws_instance.x": INTERNAL, "aws_lb.b": INTERNAL},
    ),
    "a balancer for an office": (
        _balancer("security_groups = [aws_security_group.office.id]")
        + group("office", "203.0.113.0/24")
        + LISTENER
        + TARGET % "aws_instance.x.id"
        + HIDDEN,
        {"aws_instance.x": INTERNAL, "aws_lb.b": INTERNAL},
    ),
    "a balancer with a group from a variable": (
        _balancer("security_groups = [var.any]") + LISTENER + TARGET % "aws_instance.x.id" + HIDDEN,
        {"aws_instance.x": INTERNET, "aws_lb.b": INTERNET},
    ),
    "classic, attached": (
        CLASSIC
        + 'resource "aws_elb_attachment" "a" {\n  elb = aws_elb.e.id\n  instance = aws_instance.x.id\n}\n'
        + HIDDEN,
        {"aws_instance.x": INTERNET},
    ),
    "classic, attached by its name": (
        CLASSIC
        + 'resource "aws_elb_attachment" "a" {\n  elb = "classic"\n  instance = aws_instance.x.id\n}\n'
        + HIDDEN,
        {"aws_instance.x": INTERNET},
    ),
    "classic, a scaling group": (
        CLASSIC + SCALING % "load_balancers = [aws_elb.e.name]",
        {"aws_autoscaling_group.g": INTERNET},
    ),
    "classic, a scaling group that is attached": (
        CLASSIC
        + SCALING % ""
        + 'resource "aws_autoscaling_attachment" "a" {\n  autoscaling_group_name = aws_autoscaling_group.g.id\n'
        "  elb = aws_elb.e.id\n}\n",
        {"aws_autoscaling_group.g": INTERNET},
    ),
    "classic, a service": (
        CLASSIC + 'resource "aws_ecs_service" "s" {\n  load_balancer {\n    elb_name = aws_elb.e.name\n  }\n}\n',
        {"aws_ecs_service.s": INTERNET},
    ),
    "a listener of a balancer that is not in the files": (
        'resource "aws_lb_listener" "l" {\n  load_balancer_arn = var.any\n  port = 80\n  protocol = "HTTP"\n'
        '  default_action { type = "forward" }\n}\n',
        {"aws_lb_listener.l": UNKNOWN},
    ),
}


@pytest.mark.parametrize(("text", "expected"), BEHIND_BALANCERS.values(), ids=list(BEHIND_BALANCERS))
def test_what_stands_behind_a_load_balancer(tmp_path: Path, text: str, expected: dict[str, str]) -> None:
    result = _scan(tmp_path, NET + GROUPS + text)
    found = {name: _risk(result, name) for name in expected}
    assert {name: risk.exposure for name, risk in found.items()} == expected, found


def test_the_path_through_two_balancers(tmp_path: Path) -> None:
    text, _ = BEHIND_BALANCERS["a balancer behind a balancer"]
    assert _risk(_scan(tmp_path, NET + GROUPS + text), "aws_instance.x").exposure_path == (
        "aws_instance.x <- aws_lb_target_group.t <- aws_lb.b <- aws_lb_target_group.front "
        "<- aws_lb.front (internet-facing)"
    )


# --------------------------------------------------------------------------- buckets

ALL_FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
BUCKET = 'resource "aws_s3_bucket" "b" { bucket = "shop-pictures" }\n'
ACL = 'resource "aws_s3_bucket_acl" "a" {\n  bucket = aws_s3_bucket.b.id\n  acl = %s\n}\n'
PUBLIC_ACL = ACL % '"public-read"'
POLICY = 'resource "aws_s3_bucket_policy" "p" {\n  bucket = aws_s3_bucket.b.id\n  policy = %s\n}\n'
PUBLIC_POLICY = POLICY % (
    'jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "*" }] })'
)


def _block(value: str, *flags: str, account: bool = False) -> str:
    kind = "aws_s3_account_public_access_block" if account else "aws_s3_bucket_public_access_block"
    lines = [f"  {flag} = {value}" for flag in flags or ALL_FLAGS]
    lines += [] if account else ["  bucket = aws_s3_bucket.b.id"]
    return f'resource "{kind}" "k" {{\n' + "\n".join(lines) + "\n}\n"


BUCKETS = {
    "public ACL": (PUBLIC_ACL, INTERNET),
    "public policy": (PUBLIC_POLICY, INTERNET),
    "public grant": (
        BUCKET.replace(
            " }",
            '\n  grant {\n    type = "Group"\n    permissions = ["READ"]\n'
            '    uri = "http://acs.amazonaws.com/groups/global/AllUsers"\n  }\n}',
        ),
        INTERNET,
    ),
    "the account blocks what the bucket does not": (
        PUBLIC_ACL + _block("false") + _block("true", account=True),
        INTERNAL,
    ),
    "flags from a variable": (PUBLIC_ACL + _block("var.any"), UNKNOWN),
    "an unknown ACL behind a block": (ACL % "var.any" + _block("true"), INTERNAL),
    "an unknown policy behind a block": (POLICY % "var.any" + _block("true"), INTERNAL),
    "an unknown ACL": (ACL % "var.any", UNKNOWN),
    "an ACL that is ignored": (PUBLIC_ACL + _block("true", "ignore_public_acls"), INTERNAL),
    "a policy beside an ignored ACL": (PUBLIC_ACL + PUBLIC_POLICY + _block("true", "ignore_public_acls"), INTERNET),
    "a policy that is restricted": (PUBLIC_POLICY + _block("true", "restrict_public_buckets"), INTERNAL),
    "an ACL beside a restricted policy": (
        PUBLIC_ACL + PUBLIC_POLICY + _block("true", "restrict_public_buckets"),
        INTERNET,
    ),
    "an ACL that is only refused later": (PUBLIC_ACL + _block("true", "block_public_acls"), INTERNET),
}


@pytest.mark.parametrize(("text", "expected"), BUCKETS.values(), ids=list(BUCKETS))
def test_the_exposure_of_a_bucket(tmp_path: Path, text: str, expected: str) -> None:
    result = _scan(tmp_path, 'variable "any" {}\n' + (text if "grant {" in text else BUCKET + text))
    risk = _risk(result, "aws_s3_bucket.b")
    assert risk.exposure == expected, risk.exposure_path
    assert answer(result, "CS-RISK-003") == ("fail" if expected == INTERNET else "nothing")


@pytest.mark.parametrize("bucket", ["var.any", "module.store.s3_bucket_id"])
def test_a_setting_of_a_bucket_that_is_not_in_the_files(tmp_path: Path, bucket: str) -> None:
    text = 'variable "any" {}\nmodule "store" { source = "terraform-aws-modules/s3-bucket/aws" }\n'
    text += PUBLIC_ACL.replace("aws_s3_bucket.b.id", bucket)
    risk = _risk(_scan(tmp_path, text), "aws_s3_bucket_acl.a")
    assert (risk.exposure, risk.sensitivity_reason) == (UNKNOWN, "data bucket")
    assert risk.score == 52.5  # 35 x 1.2 x 1.25


def test_a_directory_bucket_is_never_public(tmp_path: Path) -> None:
    text = 'resource "aws_s3_directory_bucket" "d" { bucket = "fast--euw1-az1--x-s3" }\n'
    text += PUBLIC_POLICY.replace("aws_s3_bucket.b.id", "aws_s3_directory_bucket.d.bucket")
    result = _scan(tmp_path, text)
    for name in ("aws_s3_directory_bucket.d", "aws_s3_bucket_policy.p"):
        risk = _risk(result, name)
        assert (risk.exposure, risk.sensitivity_reason) == (INTERNAL, "data bucket")


# --------------------------------------------------------------------------- functions and roles

FUNCTION = 'resource "aws_lambda_function" "f" { function_name = "shop-api" }\n'
FUNCTION_URL = 'resource "aws_lambda_function_url" "u" {\n  function_name = %s\n  authorization_type = %s\n}\n'


@pytest.mark.parametrize(
    ("name", "authorization", "expected"),
    [
        ("aws_lambda_function.f.function_name", '"NONE"', INTERNET),
        ("aws_lambda_function.f.arn", '"NONE"', INTERNET),
        ('"shop-api"', '"NONE"', INTERNET),
        ('"other"', '"NONE"', INTERNAL),
        ("aws_lambda_function.f.function_name", "var.any", UNKNOWN),
        ("aws_lambda_function.f.function_name", '"AWS_IAM"', INTERNAL),
    ],
)
def test_the_url_of_a_function(tmp_path: Path, name: str, authorization: str, expected: str) -> None:
    result = _scan(tmp_path, 'variable "any" {}\n' + FUNCTION + FUNCTION_URL % (name, authorization))
    assert _risk(result, "aws_lambda_function.f").exposure == expected


ROLE = """
resource "aws_iam_role" "r" {
  name               = "web"
  assume_role_policy = "{}"
}
resource "aws_iam_instance_profile" "p" {
  name = "web-profile"
  role = aws_iam_role.r.name
}
data "aws_iam_policy_document" "all" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
"""
ADMINISTRATOR = "arn:aws:iam::aws:policy/AdministratorAccess"
WITH_PROFILE = _public("[aws_security_group.open.id]\n  iam_instance_profile = aws_iam_instance_profile.p.name")
ADMIN_ROLES = {
    "an inline policy from a document": (
        'resource "aws_iam_role_policy" "p" {\n  role = aws_iam_role.r.id\n'
        "  policy = data.aws_iam_policy_document.all.json\n}\n"
    ),
    "a policy of its own from a document": (
        'resource "aws_iam_policy" "p" { policy = data.aws_iam_policy_document.all.json }\n'
        'resource "aws_iam_role_policy_attachment" "a" {\n  role = aws_iam_role.r.name\n'
        "  policy_arn = aws_iam_policy.p.arn\n}\n"
    ),
    "exclusive attachments": (
        'resource "aws_iam_role_policy_attachments_exclusive" "a" {\n  role_name = aws_iam_role.r.name\n'
        f'  policy_arns = ["{ADMINISTRATOR}"]\n}}\n'
    ),
    "the role by its name": (
        f'resource "aws_iam_role_policy_attachment" "a" {{\n  role = "web"\n  policy_arn = "{ADMINISTRATOR}"\n}}\n'
    ),
    "a policy for several roles": (
        f'resource "aws_iam_policy_attachment" "a" {{\n  name = "x"\n  roles = ["web"]\n'
        f'  policy_arn = "{ADMINISTRATOR}"\n}}\n'
    ),
}


@pytest.mark.parametrize("text", ADMIN_ROLES.values(), ids=list(ADMIN_ROLES))
def test_an_administrator_role_on_a_public_instance(tmp_path: Path, text: str) -> None:
    result = _scan(tmp_path, NET + GROUPS + ROLE + WITH_PROFILE + text)
    assert answer(result, "CS-RISK-002") == "fail"
    assert _risk(result, "aws_iam_role.r").sensitivity_reason.startswith("administrator identity: ")


def test_the_instance_profile_by_its_name(tmp_path: Path) -> None:
    attached = ADMIN_ROLES["the role by its name"]
    by_name = WITH_PROFILE.replace("aws_iam_instance_profile.p.name", '"web-profile"')
    assert answer(_scan(tmp_path / "a", NET + GROUPS + ROLE + by_name + attached), "CS-RISK-002") == "fail"
    other = WITH_PROFILE.replace("aws_iam_instance_profile.p.name", '"other-profile"')
    assert answer(_scan(tmp_path / "b", NET + GROUPS + ROLE + other + attached), "CS-RISK-002") == "nothing"


def test_a_harmless_document_makes_no_administrator(tmp_path: Path) -> None:
    text = ADMIN_ROLES["an inline policy from a document"]
    role = ROLE.replace('actions   = ["*"]', 'actions   = ["s3:GetObject"]')
    assert answer(_scan(tmp_path, NET + GROUPS + role + WITH_PROFILE + text), "CS-RISK-002") == "nothing"

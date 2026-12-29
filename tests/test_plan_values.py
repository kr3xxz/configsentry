"""What a plan says about values: which secrets were written, what is masked, what is only a copy,
and which files are plans at all."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from configsentry import scan
from configsentry.config import Config, ConfigError
from configsentry.models import ScanResult
from configsentry.output import FORMATS, render
from planfile import change, configured, const, plan, ref

KEY_LINES = [
    "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
    "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK",
]
PRIVATE_KEY = "\n".join(["-----BEGIN RSA PRIVATE KEY-----", *KEY_LINES, "-----END RSA PRIVATE KEY-----"])
PASSWORD = "Tr7-Autumn-Eagle-58"


def _write(folder: Path, document: Any, name: str = "plan.json") -> Path:
    path = folder / name
    path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
    return path


def _alone(folder: Path, document: dict[str, Any]) -> ScanResult:
    return scan(_write(folder, document), Config(), strict=True)


def _both(folder: Path, source: str, document: dict[str, Any]) -> ScanResult:
    infra = folder / "infra"
    infra.mkdir(exist_ok=True)
    (infra / "main.tf").write_text(source, encoding="utf-8")
    return scan(infra, Config(), strict=True, plan=_write(folder, document))


def _rules(result: ScanResult) -> set[tuple[str, str]]:
    return {(f.rule_id, f.resource) for f in result.findings}


# --------------------------------------------------------------------------- secrets that were passed in

CERTIFICATE = """
variable "tls_key" {
  type      = string
  sensitive = true
}

resource "aws_acm_certificate" "c" {
  private_key      = var.tls_key
  certificate_body = "body"
}
"""


def _certificate_plan() -> dict[str, Any]:
    return plan(
        [change("aws_acm_certificate.c", {"private_key": PRIVATE_KEY, "certificate_body": "body"}, {"id": True})],
        [configured("aws_acm_certificate.c", {"private_key": ref("var.tls_key"), "certificate_body": const("body")})],
        variables={"tls_key": PRIVATE_KEY},
        declared={"tls_key": {"sensitive": True}},
    )


def test_a_private_key_that_was_passed_in_is_not_called_hard_coded(tmp_path: Path) -> None:
    for result in (_both(tmp_path, CERTIFICATE, _certificate_plan()), _alone(tmp_path, _certificate_plan())):
        assert [f for f in result.findings if f.rule_id.startswith("CS-SEC")] == []
        for fmt in FORMATS:
            shown = render(fmt, result, Config())
            assert not any(line in shown for line in KEY_LINES), fmt


def test_a_key_that_terraform_made_is_not_called_hard_coded(tmp_path: Path) -> None:
    """`tls_private_key` keeps the key it made in the state; the plan shows it from then on."""
    values = {"algorithm": "RSA", "rsa_bits": 2048, "private_key_pem": PRIVATE_KEY, "id": "1"}
    document = plan(
        [change("tls_private_key.k", values, actions=("no-op",), before=values)],
        [configured("tls_private_key.k", {"algorithm": const("RSA"), "rsa_bits": const(2048)})],
    )
    result = _alone(tmp_path, document)
    assert _rules(result) == set()
    assert not any(line in render("json", result, Config()) for line in KEY_LINES)


DATABASE_URL = """
data "aws_secretsmanager_secret_version" "db" {
  secret_id = "shop/db"
}

resource "aws_lambda_function" "f" {
  function_name = "f"
  environment {
    variables = {
      DATABASE_URL = "postgres://shop:${jsondecode(data.aws_secretsmanager_secret_version.db.secret_string)["password"]}@db:5432/shop"
    }
  }
}
"""


def _database_url_plan() -> dict[str, Any]:
    secret = json.dumps({"username": "shop", "password": PASSWORD})
    url = f"postgres://shop:{PASSWORD}@db:5432/shop"
    data = "data.aws_secretsmanager_secret_version.db"
    prior = {
        "format_version": "1.0",
        "terraform_version": "1.9.8",
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": data,
                        "mode": "data",
                        "type": "aws_secretsmanager_secret_version",
                        "name": "db",
                        "values": {"secret_id": "shop/db", "secret_string": secret},
                        "sensitive_values": {"secret_string": True},
                    }
                ]
            }
        },
    }
    environment = [{"variables": ref(f"{data}.secret_string", data)}]
    return plan(
        [
            change(
                "aws_lambda_function.f", {"function_name": "f", "environment": [{"variables": {"DATABASE_URL": url}}]}
            )
        ],
        [
            configured(data, {"secret_id": const("shop/db")}),
            configured("aws_lambda_function.f", {"function_name": const("f"), "environment": environment}),
        ],
        prior_state=prior,
    )


def test_a_secret_from_a_secret_store_inside_a_longer_text_is_not_reported(tmp_path: Path) -> None:
    for result in (_both(tmp_path, DATABASE_URL, _database_url_plan()), _alone(tmp_path, _database_url_plan())):
        assert _rules(result) == set()
        assert PASSWORD not in render("json", result, Config())


def test_a_literal_beside_a_secret_that_was_passed_in_is_still_reported(tmp_path: Path) -> None:
    written = "Mild-River-4417-Stone"
    document = plan(
        [change("aws_db_instance.x", {"identifier": "x", "password": written, "master_username": "shop"})],
        [configured("aws_db_instance.x", {"identifier": const("x"), "password": const(written)})],
        variables={"other": f"prefix {written[:-1]}"},
    )
    assert ("CS-SEC-004", "aws_db_instance.x") in _rules(_alone(tmp_path, document))


# --------------------------------------------------------------------------- masking

NAMED_ADMIN = """
variable "db_user" {
  type      = string
  sensitive = true
}

resource "aws_security_group" "admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  identifier      = "main"
  username        = var.db_user
  instance_class  = "db.t3.micro"
}
"""


def _named_admin_plan() -> dict[str, Any]:
    group = {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}
    block = {
        "from_port": const(22),
        "to_port": const(22),
        "protocol": const("tcp"),
        "cidr_blocks": const(["0.0.0.0/0"]),
    }
    return plan(
        [
            change("aws_security_group.admin", group, {"id": True}),
            change(
                "aws_db_instance.main",
                {"identifier": "main", "username": "admin", "instance_class": "db.t3.micro"},
                {"id": True},
                sensitive={"username": True},
            ),
        ],
        [
            configured("aws_security_group.admin", {"ingress": [block]}),
            configured(
                "aws_db_instance.main",
                {"identifier": const("main"), "username": ref("var.db_user"), "instance_class": const("db.t3.micro")},
            ),
        ],
        variables={"db_user": "admin"},
        declared={"db_user": {"sensitive": True}},
    )


def test_a_sensitive_value_that_is_also_a_name_does_not_hide_the_name(tmp_path: Path) -> None:
    for result in (_both(tmp_path, NAMED_ADMIN, _named_admin_plan()), _alone(tmp_path, _named_admin_plan())):
        report = json.loads(render("json", result, Config()))
        resources = {entry["resource"] for entry in report["findings"]}
        assert "aws_security_group.admin" in resources, resources


# --------------------------------------------------------------------------- copies and dynamic blocks

DYNAMIC_GROUP = """
variable "ports" {
  default = [22, 3389]
}

resource "aws_security_group" "g" {
  name = "g"
  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}

resource "aws_security_group_rule" "out" {
  type              = "egress"
  security_group_id = aws_security_group.g.id
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
}
"""


def _open(port: int) -> dict[str, Any]:
    return {"from_port": port, "to_port": port, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "self": False}


def _dynamic_plan(actions: tuple[str, ...]) -> dict[str, Any]:
    group = {"name": "g", "ingress": [_open(3389), _open(22)]}
    rule = {"type": "egress", "from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}
    before = group if actions == ("no-op",) else None
    rule_expressions = {name: const(value) for name, value in rule.items()}
    rule_expressions["security_group_id"] = ref("aws_security_group.g.id", "aws_security_group.g")
    return plan(
        [
            change("aws_security_group.g", group, {} if before else {"id": True}, actions=actions, before=before),
            change("aws_security_group_rule.out", rule, {} if before else {"id": True}, actions=actions, before=before),
        ],
        [
            configured("aws_security_group.g", {"name": const("g")}),
            configured("aws_security_group_rule.out", rule_expressions),
        ],
        declared={"ports": {"default": [22, 3389]}},
    )


@pytest.mark.parametrize("actions", [("create",), ("delete", "create")])
def test_blocks_of_a_new_object_are_never_copies(tmp_path: Path, actions: tuple[str, ...]) -> None:
    """Only an object that exists holds what the provider read back from other resources."""
    for result in (_both(tmp_path, DYNAMIC_GROUP, _dynamic_plan(actions)), _alone(tmp_path, _dynamic_plan(actions))):
        assert {("CS-AWS-010", "aws_security_group.g"), ("CS-AWS-011", "aws_security_group.g")} <= _rules(result)


def test_the_files_say_which_blocks_of_an_existing_object_are_written(tmp_path: Path) -> None:
    result = _both(tmp_path, DYNAMIC_GROUP, _dynamic_plan(("no-op",)))
    assert {("CS-AWS-010", "aws_security_group.g"), ("CS-AWS-011", "aws_security_group.g")} <= _rules(result)


OPENSEARCH = """
resource "aws_opensearch_domain" "d" {
  domain_name = "logs"
}

resource "aws_opensearch_domain_policy" "p" {
  domain_name     = aws_opensearch_domain.d.domain_name
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "es:*", Resource = "*" }]
  })
}
"""


def test_a_domain_policy_that_the_provider_repeats_is_reported_once(tmp_path: Path) -> None:
    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "es:*", "Resource": "*"}],
        }
    )
    domain = {"domain_name": "logs", "access_policies": policy, "arn": "arn:aws:es:eu-west-1:1:domain/logs"}
    link = ref("aws_opensearch_domain.d.domain_name", "aws_opensearch_domain.d")
    document = plan(
        [
            change("aws_opensearch_domain.d", domain, actions=("no-op",), before=domain),
            change(
                "aws_opensearch_domain_policy.p",
                {"domain_name": "logs", "access_policies": policy},
                actions=("no-op",),
                before={"domain_name": "logs", "access_policies": policy},
            ),
        ],
        [
            configured("aws_opensearch_domain.d", {"domain_name": const("logs")}),
            configured("aws_opensearch_domain_policy.p", {"domain_name": link, "access_policies": const(policy)}),
        ],
    )
    for result in (_both(tmp_path, OPENSEARCH, document), _alone(tmp_path, document)):
        assert [f.resource for f in result.findings if f.rule_id == "CS-AWS-121"] == ["aws_opensearch_domain_policy.p"]


def test_an_administrator_policy_that_the_provider_repeats_is_reported_once(tmp_path: Path) -> None:
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
            ],
        }
    )
    role = {"name": "r", "assume_role_policy": trust, "managed_policy_arns": [admin]}
    attachment = {"name": "a", "roles": ["r"], "policy_arn": admin}
    document = plan(
        [
            change("aws_iam_role.r", role, actions=("no-op",), before=role),
            change("aws_iam_policy_attachment.a", attachment, actions=("no-op",), before=attachment),
        ],
        [
            configured("aws_iam_role.r", {"name": const("r"), "assume_role_policy": const(trust)}),
            configured(
                "aws_iam_policy_attachment.a",
                {"name": const("a"), "roles": ref("aws_iam_role.r.name", "aws_iam_role.r"), "policy_arn": const(admin)},
            ),
        ],
    )
    assert [f.resource for f in _alone(tmp_path, document).findings if f.rule_id == "CS-AWS-044"] == [
        "aws_iam_policy_attachment.a"
    ]


# --------------------------------------------------------------------------- what is a plan


def _manifest_resource() -> dict[str, Any]:
    manifest = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x", "namespace": "shop"}}
    return change("kubernetes_manifest.config", {"manifest": manifest, "object": manifest})


def test_a_plan_that_holds_a_kubernetes_manifest_is_a_plan(tmp_path: Path) -> None:
    group = {"name": "g", "ingress": [_open(22)]}
    document = plan([_manifest_resource(), change("aws_security_group.g", group, {"id": True})])
    text = json.dumps(document)
    assert text.index('"apiVersion"') < 8192
    result = scan(_write(tmp_path, text), Config(), strict=True)
    assert ("CS-AWS-010", "aws_security_group.g") in _rules(result)


def test_a_plan_with_sorted_keys_that_holds_a_manifest_is_a_plan(tmp_path: Path) -> None:
    group = {"name": "g", "ingress": [_open(22)]}
    document = plan([_manifest_resource(), change("aws_security_group.g", group, {"id": True})])
    result = scan(_write(tmp_path, json.dumps(document, sort_keys=True)), Config(), strict=True)
    assert ("CS-AWS-010", "aws_security_group.g") in _rules(result)


def test_a_plan_without_resource_changes_is_refused_when_it_plans_resources(tmp_path: Path) -> None:
    group = {"name": "g", "ingress": [_open(22)]}
    document = plan([change("aws_security_group.g", group, {"id": True})])
    del document["resource_changes"]
    with pytest.raises(ConfigError, match="resource changes"):
        scan(_write(tmp_path, document), Config(), strict=True)
    empty = plan([])
    del empty["resource_changes"]
    assert scan(_write(tmp_path, empty), Config(), strict=True).findings == []


def test_a_plan_of_a_newer_format_is_read_with_a_warning(tmp_path: Path) -> None:
    group = {"name": "g", "ingress": [_open(22)]}
    document = plan([change("aws_security_group.g", group, {"id": True})], format_version="2.0")
    result = scan(_write(tmp_path, document), Config(), strict=True)
    assert ("CS-AWS-010", "aws_security_group.g") in _rules(result)
    assert any("2.0" in notice.message for notice in result.notices if notice.kind == "warning")

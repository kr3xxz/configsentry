"""Terraform parser and expression evaluator tests (hand-written fixtures, line numbers asserted)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from configsentry.models import Unknown, is_unknown
from configsentry.parsers import terraform as tf_parser
from configsentry.parsers.tf_eval import evaluate_text
from helpers import PARSER_FIXTURES, line_of, load

BASIC = PARSER_FIXTURES / "tf_basic"
MODULE = PARSER_FIXTURES / "tf_module"
TFVARS = PARSER_FIXTURES / "tf_tfvars"
EXPRS = PARSER_FIXTURES / "tf_exprs"
BROKEN = PARSER_FIXTURES / "tf_broken"


# --------------------------------------------------------------------------- basic file


def test_basic_inventory_lists_every_block() -> None:
    loaded = load(BASIC)
    assert loaded.addresses() == [
        "aws_instance.web",
        "aws_s3_bucket.logs",
        "aws_security_group.web",
        "data.aws_ami.ubuntu",
        "locals#1",
        "provider.aws",
        "var.env",
        "var.no_default",
    ]
    assert not loaded.notices


def test_resource_kind_type_and_source() -> None:
    bucket = load(BASIC).get("aws_s3_bucket.logs")
    assert (bucket.kind, bucket.type, bucket.name, bucket.source) == ("resource", "aws_s3_bucket", "logs", "terraform")
    assert bucket.id == "aws_s3_bucket.logs"
    assert bucket.module_path == ""
    data = load(BASIC).get("data.aws_ami.ubuntu")
    assert (data.kind, data.type) == ("data", "data.aws_ami")
    provider = load(BASIC).get("provider.aws")
    assert (provider.kind, provider.type) == ("provider", "provider.aws")
    assert provider.attributes["region"] == "eu-west-1"


def test_variable_default_resolves_through_local_and_interpolation() -> None:
    bucket = load(BASIC).get("aws_s3_bucket.logs")
    assert bucket.attributes["bucket"] == "acme-prod-logs"
    assert bucket.attributes["tags"] == {"Name": "logs", "Env": "prod"}


def test_variable_without_default_is_unknown_not_a_value() -> None:
    acl = load(BASIC).get("aws_s3_bucket.logs").attributes["acl"]
    assert is_unknown(acl)
    assert "no_default" in acl.reason


def test_resource_and_attribute_line_numbers() -> None:
    main = BASIC / "main.tf"
    bucket = load(BASIC).get("aws_s3_bucket.logs")
    assert bucket.location.file == "main.tf"
    assert bucket.location.start_line == line_of(main, 'resource "aws_s3_bucket" "logs"')
    assert bucket.location.end_line == line_of(main, "# end-logs")
    assert bucket.line_map["bucket"] == line_of(main, 'bucket = "${local.prefix}-logs"')
    assert bucket.line_map["acl"] == line_of(main, "acl    = var.no_default")
    assert bucket.line_map["tags"] == line_of(main, "tags = {")
    assert bucket.line_map["tags.Name"] == line_of(main, 'Name = "logs"')
    assert bucket.line_map["tags.Env"] == line_of(main, "Env  = var.env")


def test_nested_block_values_and_line_numbers() -> None:
    main = BASIC / "main.tf"
    sg = load(BASIC).get("aws_security_group.web")
    ingress = sg.attributes["ingress"]
    assert len(ingress) == 2
    assert ingress[0]["from_port"] == 22  # local.ports[0]
    assert ingress[0]["cidr_blocks"] == ["10.0.0.0/8", "0.0.0.0/0"]
    assert sg.line_map["ingress[0]"] == line_of(main, "ingress {", nth=1)
    assert sg.line_map["ingress[1]"] == line_of(main, "ingress {", nth=2)
    assert sg.line_map["ingress[0].cidr_blocks"] == line_of(main, 'cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]')
    assert sg.line_map["ingress[0].cidr_blocks[1]"] == sg.line_map["ingress[0].cidr_blocks"]
    assert sg.line_map["ingress[1].cidr_blocks"] == line_of(main, "cidr_blocks = [var.no_default]")


def test_line_of_falls_back_to_nearest_parent() -> None:
    sg = load(BASIC).get("aws_security_group.web")
    assert sg.line_of("ingress[1].description") == sg.line_map["ingress[1]"]
    assert sg.line_of("no_such_attribute") == sg.location.start_line
    assert sg.line_of(None) == sg.location.start_line


def test_list_keeps_unknown_element() -> None:
    cidrs = load(BASIC).get("aws_security_group.web").attributes["ingress"][1]["cidr_blocks"]
    assert isinstance(cidrs, list) and len(cidrs) == 1
    assert is_unknown(cidrs[0])


def test_conditional_with_known_condition_picks_branch() -> None:
    assert load(BASIC).get("aws_instance.web").attributes["instance_type"] == "m5.large"


def test_reference_to_computed_attribute_is_unknown_with_target() -> None:
    loaded = load(BASIC)
    instance = loaded.get("aws_instance.web")
    group = loaded.get("aws_security_group.web")
    value = instance.attributes["vpc_security_group_ids"][0]
    assert is_unknown(value)
    assert value.ref == group.id
    assert ("vpc_security_group_ids", group.id) in instance.refs


def test_data_source_reference_is_unknown_with_target() -> None:
    loaded = load(BASIC)
    ami = loaded.get("aws_instance.web").attributes["ami"]
    assert is_unknown(ami)
    assert ami.ref == loaded.get("data.aws_ami.ubuntu").id


def test_count_gives_one_representative_instance() -> None:
    loaded = load(BASIC)
    assert sum(1 for r in loaded.resources if r.type == "aws_instance") == 1
    assert loaded.get("aws_instance.web").attributes["count"] == 2


# --------------------------------------------------------------------------- modules


def test_local_module_resource_gets_module_path_and_caller_inputs() -> None:
    group = load(MODULE).get("module.net.aws_security_group.this")
    assert group.module_path == "module.net"
    assert group.id == "module.net.aws_security_group.this"
    assert group.attributes["name"] == "shop-eu-west-1-sg"  # caller input beats the default
    rule = group.attributes["ingress"][0]
    assert rule["cidr_blocks"] == ["0.0.0.0/0"]  # caller input, variable has no default
    assert rule["from_port"] == 22  # module default


def test_module_resource_location_points_into_the_module_file() -> None:
    child = MODULE / "modules" / "net" / "main.tf"
    group = load(MODULE).get("module.net.aws_security_group.this")
    assert group.location.file == "modules/net/main.tf"
    assert group.location.start_line == line_of(child, 'resource "aws_security_group" "this"')
    assert group.line_map["ingress[0].cidr_blocks"] == line_of(child, "cidr_blocks = [var.open_cidr]")


def test_called_module_directory_is_not_scanned_again_as_a_root() -> None:
    loaded = load(MODULE)
    groups = [r for r in loaded.resources if r.type == "aws_security_group"]
    assert [g.address for g in groups] == ["module.net.aws_security_group.this"]


def test_module_outputs_resolve_in_the_caller() -> None:
    loaded = load(MODULE)
    app = loaded.get("aws_instance.app")
    group = loaded.get("module.net.aws_security_group.this")
    assert app.attributes["tags"]["Name"] == "shop-eu-west-1-sg"
    sg_ref = app.attributes["vpc_security_group_ids"][0]
    assert is_unknown(sg_ref) and sg_ref.ref == group.id
    assert ("vpc_security_group_ids", group.id) in app.refs


def test_remote_module_is_reported_as_not_scanned() -> None:
    loaded = load(MODULE)
    notices = [n for n in loaded.notices_of("not_scanned") if "terraform-aws-modules/vpc/aws" in n.message]
    assert len(notices) == 1
    assert "remote module" in notices[0].message
    assert notices[0].file == "main.tf"
    assert notices[0].line == line_of(MODULE / "main.tf", 'module "vpc"')
    assert is_unknown(loaded.get("aws_instance.app").attributes["subnet_id"])


def test_module_source_outside_the_scan_root_is_refused() -> None:
    loaded = load(MODULE)
    notices = [n for n in loaded.notices_of("not_scanned") if "outside" in n.message]
    assert len(notices) == 1
    assert notices[0].line == line_of(MODULE / "main.tf", 'module "escape"')


def test_module_call_itself_is_a_resource_with_inputs() -> None:
    call = load(MODULE).get("module.net")
    assert (call.kind, call.type) == ("module", "module")
    assert call.attributes["source"] == "./modules/net"
    assert call.attributes["open_cidr"] == "0.0.0.0/0"


# --------------------------------------------------------------------------- tfvars


def test_tfvars_and_auto_tfvars_override_defaults() -> None:
    bucket = load(TFVARS).get("aws_s3_bucket.b")
    assert bucket.attributes["bucket"] == "from-tfvars"  # no default, value from terraform.tfvars
    assert bucket.attributes["acl"] == "public-read"  # terraform.tfvars beats the default
    assert bucket.attributes["versioning"][0]["enabled"] is True  # prod.auto.tfvars
    assert bucket.line_map["versioning[0].enabled"] == line_of(TFVARS / "main.tf", "enabled = var.versioning")


# --------------------------------------------------------------------------- expressions


def test_jsonencode_with_unknown_part_keeps_known_structure_and_lines() -> None:
    main = EXPRS / "main.tf"
    policy_resource = load(EXPRS).get("aws_iam_policy.admin")
    policy = policy_resource.attributes["policy"]
    assert is_unknown(policy)
    statements = policy.partial["Statement"]
    assert statements[0] == {"Effect": "Allow", "Action": "*", "Resource": "*"}
    assert statements[1]["Action"] == ["s3:GetObject"]
    assert policy_resource.line_map["policy"] == line_of(main, "policy = jsonencode({")
    assert policy_resource.line_map["policy.Statement[0].Action"] == line_of(main, 'Action   = "*"')
    assert policy_resource.line_map["policy.Statement[1]"] == line_of(main, "# second-statement")


def test_interpolated_string_with_fixed_parts_cannot_equal_star() -> None:
    policy = load(EXPRS).get("aws_iam_policy.admin").attributes["policy"]
    resource = policy.partial["Statement"][1]["Resource"]
    assert is_unknown(resource)
    assert resource.could_equal("arn:aws:s3:::my-bucket/*")
    assert not resource.could_equal("*")


def test_heredoc_json_is_a_string_with_inner_line_numbers() -> None:
    main = EXPRS / "main.tf"
    role = load(EXPRS).get("aws_iam_role.heredoc")
    document = json.loads(role.attributes["assume_role_policy"])
    assert document["Statement"][0]["Principal"] == {"AWS": "*"}
    assert role.line_map["assume_role_policy"] == line_of(main, "assume_role_policy = <<EOF")
    assert role.line_map["assume_role_policy.Statement[0].Principal"] == line_of(main, '"Principal": {"AWS": "*"}')
    assert role.location.end_line == line_of(main, "# end-heredoc-role")


def test_dynamic_block_expands_when_for_each_is_known() -> None:
    main = EXPRS / "main.tf"
    group = load(EXPRS).get("aws_security_group.dyn")
    ingress = group.attributes["ingress"]
    assert [rule["from_port"] for rule in ingress] == [80, 22]
    assert [rule["cidr_blocks"] for rule in ingress] == [["10.0.0.0/8"], ["0.0.0.0/0"]]
    assert group.line_map["ingress[1].cidr_blocks"] == line_of(main, "cidr_blocks = [ingress.value.cidr]")


def test_dynamic_block_with_unknown_for_each_gives_one_representative_block() -> None:
    egress = load(EXPRS).get("aws_security_group.dyn").attributes["egress"]
    assert len(egress) == 1
    assert is_unknown(egress[0]["from_port"])
    assert egress[0]["protocol"] == "-1"


def test_concat_keeps_known_elements_next_to_unknown_ones() -> None:
    cidrs = load(EXPRS).get("aws_security_group.dyn").attributes["egress"][0]["cidr_blocks"]
    assert isinstance(cidrs, list)
    assert "0.0.0.0/0" in cidrs
    assert any(is_unknown(item) for item in cidrs)


def test_merge_function() -> None:
    assert load(EXPRS).get("aws_security_group.dyn").attributes["tags"] == {"Team": "sec", "Name": "dyn"}


def test_count_known_zero_skips_the_resource_and_unknown_count_keeps_it() -> None:
    loaded = load(EXPRS)
    assert not loaded.has("aws_s3_bucket.disabled")
    maybe = loaded.get("aws_s3_bucket.maybe")
    assert maybe.attributes["bucket"] == "mixed"
    assert maybe.attributes["acl"] == "private"


def test_for_expressions_evaluate() -> None:
    loaded = load(EXPRS)
    assert loaded.get("output.upper").attributes["value"] == ["A", "B"]
    assert loaded.get("output.by_port").attributes["value"] == {"80": "10.0.0.0/8", "22": "0.0.0.0/0"}


def test_policy_document_data_source_renders_json_attribute() -> None:
    loaded = load(EXPRS)
    policy = loaded.get("aws_iam_policy.from_doc").attributes["policy"]
    document = policy.partial if is_unknown(policy) else json.loads(policy)
    first, second = document["Statement"]
    assert first["Sid"] == "AllowAll"
    assert first["Effect"] == "Allow"
    assert first["Action"] == ["*"] and first["Resource"] == ["*"]
    assert second["Effect"] == "Allow"  # default effect
    assert second["Principal"] == {"AWS": ["*"]}
    data = loaded.get("data.aws_iam_policy_document.doc")
    assert data.attributes["statement"][0]["actions"] == ["*"]
    assert data.line_map["statement[1].principals[0]"] == line_of(EXPRS / "main.tf", "principals {")


# --------------------------------------------------------------------------- broken input


def test_broken_file_gives_an_error_entry_and_the_rest_is_still_parsed() -> None:
    loaded = load(BROKEN)
    errors = loaded.notices_of("parse_error")
    assert len(errors) == 1
    assert errors[0].file == "broken.tf"
    assert errors[0].line == 3
    assert loaded.has("aws_s3_bucket.fine")
    assert not loaded.has("aws_s3_bucket.x")


def test_deeply_nested_expression_is_an_error_not_a_crash(tmp_path: Path) -> None:
    depth = 3000
    (tmp_path / "deep.tf").write_text(
        'resource "aws_s3_bucket" "deep" {\n  x = ' + "[" * depth + "]" * depth + "\n}\n", encoding="utf-8"
    )
    (tmp_path / "ok.tf").write_text('resource "aws_s3_bucket" "ok" {\n  bucket = "ok"\n}\n', encoding="utf-8")
    loaded = load(tmp_path)
    assert loaded.has("aws_s3_bucket.ok")
    assert loaded.notices_of("parse_error") or is_unknown(loaded.get("aws_s3_bucket.deep").attributes["x"])


def test_cyclic_locals_become_unknown(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'locals {\n  a = local.b\n  b = local.a\n}\nresource "aws_s3_bucket" "c" {\n  bucket = local.a\n}\n',
        encoding="utf-8",
    )
    assert is_unknown(load(tmp_path).get("aws_s3_bucket.c").attributes["bucket"])


def test_grammar_rule_names_used_by_the_walker_exist_in_installed_python_hcl2() -> None:
    from hcl2.parser import parser

    grammar_names = {rule.origin.name for rule in parser().rules} | {
        rule.alias for rule in parser().rules if rule.alias
    }
    missing = sorted(set(tf_parser.GRAMMAR_RULES_USED) - {str(name) for name in grammar_names})
    assert not missing, f"python-hcl2 grammar no longer has: {missing}"


# --------------------------------------------------------------------------- evaluator unit cases


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("1 + 2 * 3", 7),
        ("(1 + 2) * 3", 9),
        ("10 / 4", 2.5),
        ("7 % 3", 1),
        ("-5 + 2", -3),
        ("!true", False),
        ("true && false", False),
        ("1 < 2 && 2 <= 2", True),
        ('"a" == "a" ? "yes" : "no"', "yes"),
        ('"x-${1 + 1}-y"', "x-2-y"),
        ('"keep $${literal}"', "keep ${literal}"),
        ('"tab\\tquote\\""', 'tab\tquote"'),
        ("[1, 2, 3][1]", 2),
        ('{ a = 1, "b" : 2 }.b', 2),
        ("length([1, 2, 3])", 3),
        ('join("-", ["a", "b"])', "a-b"),
        ('upper("abc")', "ABC"),
        ("contains([1, 2], 2)", True),
        ('coalesce(null, "", "x")', "x"),
        ('try(var.missing.attr, "fallback")', "fallback"),
        ("tolist([1, 2])", [1, 2]),
        ("flatten([[1], [2, 3]])", [1, 2, 3]),
        ("jsonencode({ a = [1, true, null] })", '{"a":[1,true,null]}'),
        ('jsondecode("{\\"k\\": 5}").k', 5),
        ("[for n in [1, 2, 3] : n * 2 if n != 2]", [2, 6]),
        ("{ for k, v in { a = 1 } : upper(k) => v }", {"A": 1}),
        ("[{ p = 1 }, { p = 2 }][*].p", [1, 2]),
        ("var.flag ? 1 : 0", 1),
        ("var.items[0].name", "first"),
    ],
)
def test_evaluate_known_expressions(expression: str, expected: object) -> None:
    variables = {"flag": True, "items": [{"name": "first"}], "missing": {}}
    assert evaluate_text(expression, variables=variables) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "var.nope",
        "var.nope + 1",
        '"prefix-${var.nope}"',
        "var.nope ? 1 : 2",
        "aws_instance.web.id",
        "data.aws_caller_identity.me.account_id",
        "module.remote.out",
        "each.value",
        "count.index",
        "some_unknown_function(1)",
        "timestamp()",
        "true && var.nope",
        "[var.nope][0]",
    ],
)
def test_evaluate_unknown_expressions(expression: str) -> None:
    assert isinstance(evaluate_text(expression), Unknown)


def test_unknown_short_circuits_when_the_answer_is_already_decided() -> None:
    assert evaluate_text("false && var.nope") is False
    assert evaluate_text("true || var.nope") is True
    assert evaluate_text("var.nope ? 5 : 5") == 5


def test_file_function_reads_inside_the_scan_root_only(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret.json").write_text('{"outside": true}', encoding="utf-8")
    (root / "policy.json").write_text('{"Statement": []}', encoding="utf-8")
    (root / "main.tf").write_text(
        'resource "aws_iam_policy" "inside" {\n  policy = file("${path.module}/policy.json")\n}\n'
        'resource "aws_iam_policy" "relative" {\n  policy = file("policy.json")\n}\n'
        'resource "aws_iam_policy" "outside" {\n  policy = file("${path.module}/../secret.json")\n}\n',
        encoding="utf-8",
    )
    loaded = load(root)
    assert loaded.get("aws_iam_policy.inside").attributes["policy"] == '{"Statement": []}'
    assert loaded.get("aws_iam_policy.relative").attributes["policy"] == '{"Statement": []}'
    outside = loaded.get("aws_iam_policy.outside").attributes["policy"]
    assert is_unknown(outside)
    assert "outside the scan root" in outside.reason

"""What a configuration means in Terraform.

Each case is the smallest configuration in which ConfigSentry once understood something else, and
asks one rule about it. "fail" is a problem that must be found, "nothing" a false alarm that must not
come back, "unknown" a value the files do not tell ("needs review"). Found in Phase 14.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from configsentry import Config, scan
from configsentry.models import Unknown
from configsentry.parsers import tf_eval
from helpers import Files, answer, load, write


def acl(value: str, before: str = "", extra: str = "") -> str:
    """An S3 ACL: CS-AWS-001 fails when `value` is "public-read"."""
    return f'{before}\nresource "aws_s3_bucket_acl" "a" {{\n  bucket = "x"{extra}\n  acl    = {value}\n}}\n'


def created(count: str, before: str = "") -> str:
    """A public ACL that exists when `count` is not zero."""
    return acl('"public-read"', before, f"\n  count  = {count}")


def group(cidrs: str, before: str = "", port: str = "22") -> str:
    """A security group: CS-AWS-010 fails when `cidrs` holds 0.0.0.0/0 and `port` is 22."""
    return (
        f'{before}\nresource "aws_security_group" "g" {{\n  ingress {{\n    from_port   = {port}\n'
        f'    to_port     = {port}\n    protocol    = "tcp"\n    cidr_blocks = {cidrs}\n  }}\n}}\n'
    )


def database(public: str, encrypted: str, before: str = "") -> str:
    return (
        f'{before}\nresource "aws_db_instance" "d" {{\n  engine              = "postgres"\n'
        f"  publicly_accessible = {public}\n  storage_encrypted   = {encrypted}\n}}\n"
    )


def optional(argument: str) -> str:
    return f'variable "c" {{\n  type    = object({{ v = optional({argument}) }})\n  default = {{}}\n}}\n'


def document(name: str, body: str, before: str = "") -> str:
    return (
        f'{before}\ndata "aws_iam_policy_document" "{name}" {{\n  statement {{\n    actions   = ["s3:GetObject"]\n'
        f'    resources = ["*"]\n{body}  }}\n}}\n'
    )


def principals(identifiers: str) -> str:
    return f'    principals {{\n      type        = "AWS"\n      identifiers = {identifiers}\n    }}\n'


def policy(value: str, name: str = "p") -> str:
    """A bucket policy: CS-AWS-002 fails when it allows everybody."""
    return f'resource "aws_s3_bucket_policy" "{name}" {{\n  bucket = "{name}"\n  policy = {value}\n}}\n'


U = 'variable "u" {}\n'
PUBLIC_DOCUMENT = document("d", principals('["*"]'), "").replace("  statement", "  count = 1\n  statement", 1)
SUBNETS = 'resource "aws_subnet" "s" {\n  count      = %s\n  cidr_block = "%s"\n}\n'
LIST_OF_TEXT = 'variable "l" {\n  type    = list(string)\n  default = []\n}\n'

CASES: dict[str, tuple[Files, str, str]] = {
    # ---- types of variables
    "a default inside optional()": (acl("var.c.v", optional('string, "public-read"')), "CS-AWS-001", "fail"),
    "a default inside optional(), safe": (
        database("false", "var.c.v", optional("bool, true")),
        "CS-AWS-021",
        "nothing",
    ),
    "optional() without a default is null, not an error": (
        database("false", "try(var.c.v, true)", optional("bool")),
        "CS-AWS-021",
        "fail",
    ),
    "optional() without a default is null, not public": (
        database("try(var.c.v, true)", "true", optional("bool")),
        "CS-AWS-020",
        "nothing",
    ),
    "optional() without a default can be compared with null": (
        database("true", "var.c.v == null ? true : var.c.v", optional("bool")),
        "CS-AWS-021",
        "nothing",
    ),
    "a null given for optional() with a default": (
        {
            "main.tf": 'module "m" {\n  source = "./m"\n  c      = { v = null }\n}\n',
            "m/main.tf": acl("var.c.v", optional('string, "public-read"').replace("default = {}", "")),
        },
        "CS-AWS-001",
        "fail",
    ),
    "optional() in an object in a map": (
        acl(
            'var.c["a"].in.v',
            'variable "c" {\n'
            '  type = map(object({ in = optional(object({ v = optional(string, "public-read") }), {}) }))\n'
            "  default = { a = {} }\n}\n",
        ),
        "CS-AWS-001",
        "fail",
    ),
    "a text for a truth value": (
        created("var.on == true ? 1 : 0", 'variable "on" {\n  type    = bool\n  default = "true"\n}\n'),
        "CS-AWS-001",
        "fail",
    ),
    "a number for a text": (
        created('var.p == "22" ? 1 : 0', 'variable "p" {\n  type    = string\n  default = 22\n}\n'),
        "CS-AWS-001",
        "fail",
    ),
    "a count written as text": (created('"0"'), "CS-AWS-001", "nothing"),
    "a count from a text": (
        created("var.n", 'variable "n" {\n  type    = number\n  default = "0"\n}\n'),
        "CS-AWS-001",
        "nothing",
    ),
    "the text 1 for true": (database('"1"', "true"), "CS-AWS-020", "fail"),
    "null for a variable that must not be null": (
        {
            "main.tf": 'module "m" {\n  source = "./m"\n  acl    = null\n}\n',
            "m/main.tf": acl("var.acl", 'variable "acl" {\n  default  = "public-read"\n  nullable = false\n}\n'),
        },
        "CS-AWS-001",
        "fail",
    ),
    "null for a variable that may be null": (
        {
            "main.tf": 'module "m" {\n  source = "./m"\n  acl    = null\n}\n',
            "m/main.tf": acl("var.acl", 'variable "acl" {\n  default  = "public-read"\n}\n'),
        },
        "CS-AWS-001",
        "nothing",
    ),
    "a list is never equal to []": (acl('var.l == [] ? "private" : "public-read"', LIST_OF_TEXT), "CS-AWS-001", "fail"),
    "a list of 1 is not a list of true": (
        acl('[1] == [true] ? "private" : "public-read"'),
        "CS-AWS-001",
        "fail",
    ),
    # ---- elements that are not known
    "anytrue() of something unknown": (created("anytrue([var.u]) ? 1 : 0", U), "CS-AWS-001", "fail"),
    "alltrue() of something unknown": (created("alltrue([var.u]) ? 1 : 0", U), "CS-AWS-001", "fail"),
    "alltrue() with a known false": (created("alltrue([var.u, false]) ? 1 : 0", U), "CS-AWS-001", "nothing"),
    "contains() with something unknown": (created('contains([var.u, "dev"], "prod") ? 1 : 0', U), "CS-AWS-001", "fail"),
    "contains() that is decided": (created('contains([var.u, "dev"], "dev") ? 0 : 1', U), "CS-AWS-001", "nothing"),
    "compact() of something unknown": (created("length(compact([var.u])) == 0 ? 1 : 0", U), "CS-AWS-001", "fail"),
    "concat() with an unknown list": (created("length(concat(var.u, [])) == 2 ? 1 : 0", U), "CS-AWS-001", "fail"),
    "the first element before an unknown list": (
        acl('element(concat(["public-read"], var.u), 0)', U),
        "CS-AWS-001",
        "fail",
    ),
    "an element behind an unknown list": (acl('concat(var.u, ["public-read"])[1]', U), "CS-AWS-001", "unknown"),
    "a list with something unknown is not a known list": (
        created('[var.u] == ["x"] ? 1 : 0', U),
        "CS-AWS-001",
        "fail",
    ),
    "a map merged after an unknown one": (
        group("[local.r.cidr]", U + 'locals { r = merge(var.u, { port = 22, cidr = "0.0.0.0/0" }) }\n', "local.r.port"),
        "CS-AWS-010",
        "fail",
    ),
    "a map merged before an unknown one": (
        group("[local.r.cidr]", U + 'locals { r = merge({ cidr = "0.0.0.0/0" }, var.u) }\n'),
        "CS-AWS-010",
        "unknown",
    ),
    # ---- references to resources, data sources and modules
    "a splat is a list": (
        PUBLIC_DOCUMENT + policy("element(data.aws_iam_policy_document.d.*.json, 0)"),
        "CS-AWS-002",
        "fail",
    ),
    "a splat with the index behind it": (
        PUBLIC_DOCUMENT + policy("data.aws_iam_policy_document.d.*.json[0]"),
        "CS-AWS-002",
        "fail",
    ),
    "a splat that is joined": (
        PUBLIC_DOCUMENT + policy('join("", data.aws_iam_policy_document.d[*].json)'),
        "CS-AWS-002",
        "fail",
    ),
    "a splat has a length": (
        acl('length(aws_subnet.s[*].cidr_block) == 1 ? "public-read" : "private"', SUBNETS % ("1", "10.0.0.0/8")),
        "CS-AWS-001",
        "fail",
    ),
    "a splat in concat()": (
        group('concat(aws_subnet.s[*].cidr_block, ["0.0.0.0/0"])', SUBNETS % ("1", "10.0.0.0/8")),
        "CS-AWS-010",
        "fail",
    ),
    "a splat of a module": (
        {
            "main.tf": 'module "m" {\n  source = "./m"\n  count  = 1\n}\n' + acl("one(module.m[*].acl)"),
            "m/main.tf": 'output "acl" { value = "public-read" }\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "the first of no instances": (
        group('[try(aws_subnet.s[0].cidr_block, "0.0.0.0/0")]', SUBNETS % ("0", "10.0.0.0/8")),
        "CS-AWS-010",
        "fail",
    ),
    "the first of no module instances": (
        {
            "main.tf": 'module "m" {\n  source = "./m"\n  count  = 0\n}\n' + acl('try(module.m[0].acl, "public-read")'),
            "m/main.tf": 'output "acl" { value = "private" }\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "an attribute of a nested block that only exists after apply": (
        'resource "aws_dynamodb_table" "t" {\n  name = "t"\n  server_side_encryption { enabled = true }\n}\n'
        'resource "aws_sns_topic" "s" {\n'
        "  kms_master_key_id = aws_dynamodb_table.t.server_side_encryption[0].kms_key_arn\n}\n",
        "CS-AWS-101",
        "nothing",
    ),
    "an attribute written as null that the provider fills in": (
        'variable "kms" { default = null }\n'
        'resource "aws_ebs_volume" "v" {\n  encrypted  = true\n  kms_key_id = var.kms\n}\n'
        'resource "aws_sns_topic" "s" {\n  kms_master_key_id = aws_ebs_volume.v.kms_key_id\n}\n',
        "CS-AWS-101",
        "nothing",
    ),
    "one instance for each bucket": (
        'resource "aws_s3_bucket" "b" {\n  for_each = toset(["logs", "data"])\n  bucket   = each.key\n}\n'
        'resource "aws_s3_bucket_versioning" "v" {\n  for_each = aws_s3_bucket.b\n  bucket   = each.value.id\n'
        '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n',
        "CS-AWS-005",
        "nothing",
    ),
    "one instance for each bucket, by a for expression": (
        'resource "aws_s3_bucket" "b" {\n  for_each = toset(["logs", "data"])\n  bucket   = each.key\n}\n'
        'resource "aws_s3_bucket_versioning" "v" {\n  for_each = { for k, b in aws_s3_bucket.b : k => b.id }\n'
        '  bucket   = each.value\n  versioning_configuration {\n    status = "Enabled"\n  }\n}\n',
        "CS-AWS-005",
        "nothing",
    ),
    "one module call for each bucket": (
        {
            "main.tf": 'resource "aws_s3_bucket" "b" {\n'
            '  for_each = toset(["logs", "data"])\n  bucket   = each.key\n}\n'
            'module "v" {\n  source   = "./v"\n  for_each = aws_s3_bucket.b\n  id       = each.value.id\n}\n',
            "v/main.tf": 'variable "id" {}\nresource "aws_s3_bucket_versioning" "v" {\n  bucket = var.id\n'
            '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n',
        },
        "CS-AWS-005",
        "nothing",
    ),
    "each.value of the only instance": (
        acl("each.value.acl", "", '\n  for_each = { a = { acl = "public-read" } }'),
        "CS-AWS-001",
        "fail",
    ),
    "each.value that differs between the instances": (
        acl("each.value", "", '\n  for_each = { a = "public-read", b = "private" }'),
        "CS-AWS-001",
        "unknown",
    ),
    "an output of a module that stands further down": (
        {
            "main.tf": 'module "app" {\n  source = "./app"\n  acl    = try(module.net.acl, "private")\n}\n'
            'module "net" {\n  source = "./net"\n}\n',
            "app/main.tf": acl("var.acl", 'variable "acl" {}\n'),
            "net/main.tf": 'output "acl" { value = "public-read" }\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "two modules that use each other's outputs": (
        {
            "main.tf": 'module "a" {\n  source = "./a"\n  acl    = module.b.acl\n}\n'
            'module "b" {\n  source = "./b"\n  name   = module.a.name\n}\n',
            "a/main.tf": acl("var.acl", 'variable "acl" {}\noutput "name" { value = "x" }\n'),
            "b/main.tf": 'variable "name" {}\noutput "acl" { value = var.name == "x" ? "public-read" : "private" }\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    # ---- blocks
    "a dynamic block that is known to be empty": (
        'variable "key" { default = null }\nresource "aws_s3_bucket" "b" {\n  bucket = "b"\n'
        '  dynamic "server_side_encryption_configuration" {\n    for_each = var.key == null ? [] : [var.key]\n'
        "    content {\n      rule {\n        apply_server_side_encryption_by_default {\n"
        '          sse_algorithm = "aws:kms"\n        }\n      }\n    }\n  }\n}\n',
        "CS-AWS-004",
        "fail",
    ),
    "the key of a set is its value": (
        'resource "aws_security_group" "g" {\n  dynamic "ingress" {\n    for_each = toset([22])\n    content {\n'
        '      from_port   = ingress.key\n      to_port     = ingress.key\n      protocol    = "tcp"\n'
        '      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}\n',
        "CS-AWS-010",
        "fail",
    ),
    "the 201st item of a dynamic block": (
        'resource "aws_security_group" "g" {\n'
        '  dynamic "ingress" {\n    for_each = concat(range(1000, 1200), [22])\n'
        "    content {\n      from_port   = ingress.value\n      to_port     = ingress.value\n"
        '      protocol    = "tcp"\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}\n',
        "CS-AWS-010",
        "fail",
    ),
    # ---- policy documents
    "no effect means Allow": (
        'data "aws_iam_policy_document" "d" {\n  statement {\n    effect    = null\n    actions   = ["*"]\n'
        '    resources = ["*"]\n  }\n}\n',
        "CS-AWS-040",
        "fail",
    ),
    "no effect means Allow, in the rendered document": (
        document("d", "    effect = null\n" + principals('["*"]')) + policy("data.aws_iam_policy_document.d.json"),
        "CS-AWS-002",
        "fail",
    ),
    "everybody beside somebody unknown": (
        U + document("d", principals('["*"]') + principals("var.u")) + policy("data.aws_iam_policy_document.d.json"),
        "CS-AWS-002",
        "fail",
    ),
    "a document that merges an empty list": (
        document("d", principals('["*"]')).replace("  statement", "  source_policy_documents = []\n  statement", 1)
        + policy("data.aws_iam_policy_document.d.json"),
        "CS-AWS-002",
        "fail",
    ),
    # ---- files
    "an override file wins": (
        {"main.tf": acl('"public-read"'), "override.tf": 'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}\n'},
        "CS-AWS-001",
        "nothing",
    ),
    "an override file changes a default": (
        {
            "main.tf": acl("var.acl"),
            "variables.tf": 'variable "acl" { default = "private" }\n',
            "dev_override.tf": 'variable "acl" { default = "public-read" }\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "an override file replaces blocks of the same type": (
        {
            "main.tf": group('["0.0.0.0/0"]'),
            "main_override.tf": 'resource "aws_security_group" "g" {\n'
            "  ingress {\n    from_port   = 22\n    to_port     = 22\n"
            '    protocol    = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n',
        },
        "CS-AWS-010",
        "nothing",
    ),
    "terraform.tfvars.json": (
        {
            "main.tf": acl("var.acl", 'variable "acl" { default = "private" }\n'),
            "terraform.tfvars.json": '{"acl": "public-read"}\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "the order of the files with values": (
        {
            "main.tf": acl("var.acl", 'variable "acl" { default = "private" }\n'),
            "terraform.tfvars": 'acl = "authenticated-read"\n',
            "a.auto.tfvars.json": '{"acl": "public-read"}\n',
            "b.auto.tfvars": 'acl = "private"\n',
        },
        "CS-AWS-001",
        "nothing",
    ),
    "a directory that calls itself": (
        {"main.tf": 'module "m" {\n  source = "./"\n}\n' + acl('"public-read"')},
        "CS-AWS-001",
        "fail",
    ),
    "two directories that call each other": (
        {
            "a/main.tf": 'module "b" {\n  source = "../b"\n}\n' + acl('"public-read"'),
            "b/main.tf": 'module "a" {\n  source = "../a"\n}\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "a root with values of its own that a test calls too": (
        {
            "main.tf": acl("var.acl", 'variable "acl" {}\n'),
            "terraform.tfvars": 'acl = "public-read"\n',
            "tests/setup/main.tf": 'module "m" {\n  source = "../../"\n  acl    = "private"\n}\n',
        },
        "CS-AWS-001",
        "fail",
    ),
    "a module that is only called with a count of 0": (
        {"main.tf": 'module "m" {\n  source = "./m"\n  count  = 0\n}\n', "m/main.tf": acl('"public-read"')},
        "CS-AWS-001",
        "nothing",
    ),
    "a fallback for a variable in a file that cannot be read": (
        {
            "main.tf": acl('try(var.acl, "private")'),
            "variables.tf": 'variable "acl" { default = "public-read" }\nx = = 1\n',
        },
        "CS-AWS-001",
        "unknown",
    ),
    # ---- try() and can()
    "try() of what is not evaluated here": (
        acl('try(replace("public-read", "/ /", ""), "private")'),
        "CS-AWS-001",
        "unknown",
    ),
    "can() with a width in format()": (created('can(format("%05d", 5)) ? 1 : 0'), "CS-AWS-001", "fail"),
    "can() of a list with an error in it": (
        acl('can([var.m.nope]) ? "private" : "public-read"', 'variable "m" { default = { a = 1 } }\n'),
        "CS-AWS-001",
        "fail",
    ),
    "try() of a condition with an error in it": (
        acl('try(var.m["nope"] ? "x" : "y", "public-read")', 'variable "m" { default = { a = 1 } }\n'),
        "CS-AWS-001",
        "fail",
    ),
    "try() of a text with an error in it": (
        acl('try("x${var.m.nope}", "public-read")', 'variable "m" { default = { a = 1 } }\n'),
        "CS-AWS-001",
        "fail",
    ),
    "try() of a function with an error in it": (
        acl('try(upper(var.m.nope), "public-read")', 'variable "m" { default = { a = 1 } }\n'),
        "CS-AWS-001",
        "fail",
    ),
    # ---- order and small functions
    "a map is read in the order of its keys": (
        acl('[for k, v in { b = "private", a = "public-read" } : v][0]'),
        "CS-AWS-001",
        "fail",
    ),
    "a set is sorted": (acl('tolist(toset(["private", "public-read", "a"]))[2]'), "CS-AWS-001", "fail"),
    "the key of a set in a for expression": (acl('[for k, v in toset(["public-read"]) : k][0]'), "CS-AWS-001", "fail"),
    "a key in parentheses": (
        acl('lookup(merge([for k in ["a", "b"] : { (k) = "public-read" }]...), "a", "private")'),
        "CS-AWS-001",
        "fail",
    ),
    "a number as a key": (acl('lookup({ "22" = "public-read" }, 22, "private")'), "CS-AWS-001", "fail"),
    "title() keeps the other letters": (
        acl('title("publicRead") == "PublicRead" ? "public-read" : "private"'),
        "CS-AWS-001",
        "fail",
    ),
    "max() of texts": (acl('max("10", "9") == 10 ? "public-read" : "private"'), "CS-AWS-001", "fail"),
    "a remainder has the sign of the first number": (
        acl('-5 % 3 == -2 ? "public-read" : "private"'),
        "CS-AWS-001",
        "fail",
    ),
    "range() counts down": (acl('length(range(4, 1)) == 3 ? "public-read" : "private"'), "CS-AWS-001", "fail"),
    "substr() from the end": (acl('substr("xx-public-read", -11, -1)'), "CS-AWS-001", "fail"),
}


@pytest.mark.parametrize("name", list(CASES))
def test_a_configuration_means_what_it_means_in_terraform(name: str, tmp_path: Path) -> None:
    files, rule, expected = CASES[name]
    assert answer(scan(write(tmp_path, files), Config(), strict=True), rule) == expected


def test_a_list_of_principals_is_not_shared_between_documents(tmp_path: Path) -> None:
    """The second block of one document was added to the local that another document uses."""
    text = (
        'locals { trusted = ["arn:aws:iam::111122223333:root"] }\n'
        + document("open", principals("local.trusted") + principals('["*"]'))
        + document("closed", principals("local.trusted"))
        + policy("data.aws_iam_policy_document.open.json", "o")
        + policy("data.aws_iam_policy_document.closed.json", "c")
    )
    result = scan(write(tmp_path, text), Config(), strict=True)
    assert answer(result, "CS-AWS-002", "aws_s3_bucket_policy.o") == "fail"
    assert answer(result, "CS-AWS-002", "aws_s3_bucket_policy.c") == "nothing"


SPELLINGS = {
    "a name with an accent": "a = { " + chr(0xE9) + "t" + chr(0xE9) + " = 1 }",
    "a comment before a value": "a = /* c */ 1",
    "two exclamation marks": "a = !!true",
    "strip markers": 'a = "x ${~ "y" ~} z"',
    "a line break after the opening": 'a = "x${\n    1\n  }"',
    "an escaped opening that never closes": 'a = "$${"',
    "a minus at the start of a line": "a = (\n    5\n    - 2\n  )",
    "a heredoc name with an underscore": "a = <<_EOT\nx\n_EOT",
}


@pytest.mark.parametrize("name", list(SPELLINGS))
def test_a_file_is_not_lost_because_of_a_spelling_the_library_refuses(name: str, tmp_path: Path) -> None:
    """Valid HCL that python-hcl2 cannot read. The whole file was given up, with a notice."""
    text = "locals {\n  " + SPELLINGS[name] + "\n}\n" + acl('"public-read"')
    result = scan(write(tmp_path, text), Config(), strict=True)
    assert result.notices == []
    hits = [f for f in result.findings if f.rule_id == "CS-AWS-001"]
    assert [f.location.start_line for f in hits] == [text.split("\n").index('  acl    = "public-read"') + 1]


def test_values_survive_a_second_try_with_another_spelling(tmp_path: Path) -> None:
    accent = "Propri" + chr(0xE9) + "t" + chr(0xE9)
    text = (
        'locals {\n  text = <<_EOT\n  first # no comment\n\n  ${upper("x")} // no comment\n_EOT\n'
        f'  keys = {{ {accent} = "v", "k" = "a # b" }}\n  num  = (\n    5 # five\n    - 2\n  )\n'
        '  on   = !!true\n  esc  = "$${x} %%{y} $${"\n  trim = "a ${~ "b" ~} c"\n}\n'
        'output "all" {\n  value = [local.text, local.keys, local.num, local.on, local.esc, local.trim]\n}\n'
    )
    value = load(write(tmp_path, text)).get("output.all").attributes["value"]
    assert value == [
        "  first # no comment\n\n  X // no comment\n",
        {accent: "v", "k": "a # b"},
        3,
        True,
        "${x} %{y} ${",
        "abc",
    ]


def test_loops_that_use_up_their_budget_do_not_switch_the_scan_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the limit every value of the rest of the scan was unknown, literals too: "PASS"."""
    monkeypatch.setattr(tf_eval, "MAX_LOOP_STEPS", 12_000)
    loops = "".join(f"  l{i} = [for a in range(40) : [for b in range(100) : 1]]\n" for i in range(3))
    result = scan(write(tmp_path, {"a.tf": f"locals {{\n{loops}}}\n", "main.tf": group('["0.0.0.0/0"]')}), Config())
    assert answer(result, "CS-AWS-010") == "fail"
    assert [(n.file, n.line) for n in result.notices if "too much work" in n.message] == [("a.tf", 3), ("a.tf", 4)]


@pytest.mark.parametrize(
    "bad",
    [
        'data "aws_iam_policy_document" "d" {\n  statement = null\n}\n' + policy("data.aws_iam_policy_document.d.json"),
        'data "aws_iam_policy_document" "d" {\n  statement = "x"\n}\n' + policy("data.aws_iam_policy_document.d.json"),
        "locals {\n  a = [1]\n  b = local.a[1e999]\n}\n",
        "locals {\n  a = [1]\n  b = local.a[-1e999]\n  c = -1e999 == 1e999 ? 1 : 2\n}\n",
        "locals {\n  a = " + "9" * 4301 + "\n}\n",
        'locals {\n  a = jsondecode("[' + "9" * 4301 + ']")\n}\n',
    ],
)
def test_one_bad_expression_does_not_end_the_scan(bad: str, tmp_path: Path) -> None:
    result = scan(write(tmp_path, {"a.tf": bad, "main.tf": acl('"public-read"')}), Config(), strict=True)
    assert answer(result, "CS-AWS-001") == "fail"


def _squares() -> str:
    lines = ["  n0 = 99999999999"] + [f"  n{i} = local.n{i - 1} * local.n{i - 1}" for i in range(1, 40)]
    return "locals {\n" + "\n".join(lines) + "\n}\n"


def _doubled(first: str, step: str, times: int) -> str:
    lines = [f"  d0 = {first}"] + [f"  d{i} = {step.replace('X', f'local.d{i - 1}')}" for i in range(1, times)]
    last = f"local.d{times - 1}"
    return "locals {\n" + "\n".join(lines) + "\n}\n" + f'output "o" {{\n  value = {last}\n}}\n'


SLOW = {
    "blanks in a heredoc": "locals {\n  a = <<EOT\nx" + " " * 60_000 + "y\nEOT\n}\n",
    "blank lines in a heredoc": "locals {\n  a = <<EOT\nx" + "\n" * 60_000 + "y\nEOT\n}\n",
    "heredocs that never end": "locals {\n" + "  a = <<EOT\n" * 20_000,
    "heredocs that never end, each with a name of its own": "locals {\n"
    + "".join(f"  a = <<E{i}\n" for i in range(20_000)),
    "blank lines in a list": "locals {\n  a = [" + "\n" * 200_000 + "1]\n  b = !!true\n}\n",
    "numbers that square themselves": _squares(),
    "a text that doubles": _doubled('"0123456789"', '"${X}${X}"', 60),
    "a list that doubles": _doubled('["a", "b"]', "concat(X, X)", 60),
    "a list of lists that doubles": _doubled('["a", "b"]', "[X, X]", 60),
    "a map of maps that doubles": _doubled('{ a = "b" }', "{ l = X, r = X }", 60),
    "a flattened list of lists": _doubled('["a", "b"]', "[X, X]", 60).replace("value = local", "value = flatten(local")[
        :-3
    ]
    + ")\n}\n",
    "dynamic blocks in dynamic blocks": 'resource "x_y" "z" {\n'
    + "".join(f'dynamic "a{i}" {{\nfor_each = range(200)\ncontent {{\n' for i in range(4))
    + "v = 1\n"
    + "}\n}\n" * 4
    + "}\n",
    "functions over a long list in a loop": "locals {\n  big = range(5000)\n"
    "  a = [for i in range(4000) : contains(local.big, -1)]\n  b = [for i in range(4000) : contains(local.big, -1)]\n"
    "  c = [for i in range(4000) : contains(local.big, -1)]\n}\n",
}


def test_the_many_texts_that_one_value_can_have_are_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fifty large texts in every argument would fill the memory with a few lines."""
    monkeypatch.setattr(tf_eval, "MAX_COMPUTED", 2_000_000)
    text = U + _doubled('"0123456789"', '"${X}${X}"', 12)
    numbers = ", ".join(f'"{number}"' for number in range(50))
    text += f"locals {{\n  one = [{numbers}][var.u]\n}}\n"
    for number in range(10):
        text += f'resource "aws_sqs_queue" "q{number}" {{\n  name = "${{local.one}}${{local.d11}}{number}"\n}}\n'
    queues = [r for r in scan(write(tmp_path, text)).resources if r.type == "aws_sqs_queue"]
    names = [queue.attributes["name"] for queue in queues]
    sizes = [sum(map(len, name.options or ())) for name in names if isinstance(name, Unknown)]
    assert len(names) == 10 and max(sizes) > 1_000_000
    assert sum(sizes) < 10 * max(sizes)
    assert sum(sizes) <= tf_eval.MAX_COMPUTED + max(sizes)


@pytest.mark.parametrize("name", list(SLOW))
def test_an_absurd_input_ends_quickly_and_the_rest_is_scanned(name: str, tmp_path: Path) -> None:
    started = time.perf_counter()
    result = scan(write(tmp_path, {"a.tf": SLOW[name], "main.tf": acl('"public-read"')}), Config(), strict=True)
    assert answer(result, "CS-AWS-001") == "fail"
    assert time.perf_counter() - started < 15


def test_more_items_than_a_dynamic_block_is_expanded_to_are_said(tmp_path: Path) -> None:
    text = (
        'resource "aws_security_group" "g" {\n  dynamic "ingress" {\n    for_each = range(3000)\n    content {\n'
        "      from_port = ingress.value\n    }\n  }\n}\n"
    )
    result = scan(write(tmp_path, text), Config(), strict=True)
    assert [(n.kind, n.file, n.line) for n in result.notices] == [("warning", "main.tf", 2)]
    assert "3000 items" in result.notices[0].message


def test_paths_are_those_of_terraform_and_not_of_this_computer(tmp_path: Path) -> None:
    files = {
        "main.tf": 'module "m" {\n  source = "./modules/m"\n}\n'
        'output "root" {\n  value = "${path.module}|${path.root}"\n}\n'
        'output "child" {\n  value = module.m.where\n}\n',
        "modules/m/main.tf": 'output "where" {\n'
        '  value = "${path.module}|${path.root}|${file("${path.module}/t.txt")}"\n}\n',
        "modules/m/t.txt": "text",
    }
    loaded = load(write(tmp_path, files))
    values: dict[str, Any] = {name: loaded.get(f"output.{name}").attributes["value"] for name in ("root", "child")}
    assert values == {"root": ".|.", "child": "modules/m|.|text"}

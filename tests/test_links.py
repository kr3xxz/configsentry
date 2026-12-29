"""Which resources belong together when a name says so, and what is said when the files do not tell.

A bucket and its settings are separate resources. They belong together when one refers to the other
or when both have the same name, also when nobody knows what that name is. Found in Phase 14.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from configsentry import Config, scan
from helpers import Files, answer, write

FLAGS = "".join(
    f"  {flag} = true\n"
    for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
)


def bucket(argument: str = "", name: str = "b") -> str:
    return f'resource "aws_s3_bucket" "{name}" {{\n  {argument}\n}}\n'


def guard(argument: str, name: str = "p", flags: str = FLAGS) -> str:
    """A complete public access block: without one that belongs to the bucket, CS-AWS-003 fails."""
    return f'resource "aws_s3_bucket_public_access_block" "{name}" {{\n  {argument}\n{flags}}}\n'


def pair(name: str, other: str, before: str = "") -> str:
    """A bucket and a public access block, each with the name it is given."""
    return before + bucket(f"bucket = {name}") + guard(f"bucket = {other}")


VARIABLES = "".join(f'variable "{name}" {{}}\n' for name in ("a", "b", "list", "object"))
ACCOUNT = 'data "aws_caller_identity" "me" {}\n'
RANDOM = 'resource "random_id" "r" {\n  byte_length = 4\n}\nresource "random_id" "other" {\n  byte_length = 4\n}\n'
OTHER = 'data "aws_s3_bucket" "o" {\n  bucket = "%s"\n}\n'
VERSIONED = 'resource "aws_s3_bucket_versioning" "v" {\n  bucket = aws_s3_bucket.b.id\n}\n'

SAME: dict[str, Files] = {
    "a literal name": pair('"x"', '"x"'),
    "a variable": pair("var.a", "var.a", VARIABLES),
    "a variable in a text of its own": pair("var.a", '"${var.a}"', VARIABLES),
    "a text with a variable": pair('"app-${var.a}"', '"app-${var.a}"', VARIABLES),
    "a text with two variables": pair('"${var.a}-${var.b}"', '"${var.a}-${var.b}"', VARIABLES),
    "a local": pair("local.n", '"app-${var.a}"', VARIABLES + 'locals {\n  n = "app-${var.a}"\n}\n'),
    "a function": pair("lower(var.a)", "lower(var.a)", VARIABLES),
    "a function of several values": pair(
        'join("-", [var.a, "logs", var.b])', 'join("-", [var.a, "logs", var.b])', VARIABLES
    ),
    "a format": pair('format("%s-data", var.a)', 'format("%s-data", var.a)', VARIABLES),
    "an attribute of a variable": pair("var.object.name", 'var.object["name"]', VARIABLES),
    "an element of a variable": pair("var.list[1]", "var.list[1]", VARIABLES),
    "a condition": pair('var.a ? "x" : "y"', 'var.a ? "x" : "y"', VARIABLES),
    "the number of the account": pair(
        '"logs-${data.aws_caller_identity.me.account_id}"', '"logs-${data.aws_caller_identity.me.account_id}"', ACCOUNT
    ),
    "a random part": pair('"x-${random_id.r.hex}"', '"x-${random_id.r.hex}"', RANDOM),
    "the output of a module that is not scanned": pair(
        "module.label.id", "module.label.id", 'module "label" {\n  source = "acme/label/null"\n}\n'
    ),
    "a data source for the bucket itself": pair('"x"', "data.aws_s3_bucket.o.id", OTHER % "x"),
    "a data source with the same variable": pair(
        "var.a", "data.aws_s3_bucket.o.id", VARIABLES + 'data "aws_s3_bucket" "o" {\n  bucket = var.a\n}\n'
    ),
    "the id of another setting of the bucket": pair(
        '"x"',
        "aws_s3_bucket_versioning.v.id",
        'resource "aws_s3_bucket_versioning" "v" {\n  bucket = aws_s3_bucket.b.id\n}\n',
    ),
    "the id of another setting of a bucket without a name": bucket() + VERSIONED
    + guard("bucket = aws_s3_bucket_versioning.v.id"),
    "the id of another setting, or of the bucket": VARIABLES + bucket() + VERSIONED
    + guard("bucket = var.a ? aws_s3_bucket_versioning.v.id : aws_s3_bucket.b.id"),
    "a module that gets the name": {
        "main.tf": VARIABLES
        + bucket("bucket = var.a")
        + 'module "m" {\n  source = "./m"\n  name   = var.a\n}\nmodule "n" {\n  source = "./m"\n  name   = "else"\n}\n',
        "m/main.tf": 'variable "name" {}\n' + guard("bucket = var.name"),
    },
    "the instances of both": (
        bucket('for_each = toset(["x", "y"])\n  bucket = each.key')
        + guard('for_each = toset(["x", "y"])\n  bucket = each.key')
    ),
    "a text for each instance": (
        bucket('for_each = toset(["x", "y"])\n  bucket = "app-${each.key}"')
        + guard('for_each = toset(["y", "x"])\n  bucket = "app-${each.value}"')
    ),
    "the instances of a collection that is not known": (
        VARIABLES
        + bucket('for_each = toset(var.list)\n  bucket = "app-${each.key}"')
        + guard('for_each = toset(var.list)\n  bucket = "app-${each.key}"')
    ),
    "the instances of a map that is not known": (
        VARIABLES
        + bucket("for_each = var.object\n  bucket = each.value.name")
        + guard("for_each = var.object\n  bucket = each.value.name")
    ),
    "a count": bucket('count = 2\n  bucket = "app-${count.index}"')
    + guard('count = 2\n  bucket = "app-${count.index}"'),
    "a count that is not known": (
        VARIABLES
        + bucket('count = var.a\n  bucket = "app-${count.index}"')
        + guard('count = var.a\n  bucket = "app-${count.index}"')
    ),
    "one resource for several buckets": (
        bucket('bucket = "x"') + bucket('bucket = "y"', "c")
        + guard('for_each = toset(["x", "y"])\n  bucket = each.key')
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", SAME)
def test_the_same_name_is_the_same_bucket(name: str, tmp_path: Path) -> None:
    assert answer(scan(write(tmp_path, SAME[name])), "CS-AWS-003") == "nothing"


DIFFERENT: dict[str, str] = {
    "another literal name": pair('"x"', '"y"'),
    "another end": pair('"${var.a}-data"', '"${var.a}-logs"', VARIABLES),
    "another start": pair('"data-${var.a}"', '"logs-${var.a}"', VARIABLES),
    "a text that the name cannot be": pair('"x"', '"logs-${var.a}"', VARIABLES),
    "a data source for another bucket": pair('"x"', "data.aws_s3_bucket.o.id", OTHER % "other"),
    "a bucket of a module that is not scanned": pair(
        '"x"', "module.logs.bucket_id", 'module "logs" {\n  source = "acme/bucket/aws"\n}\n'
    ),
    "a name that AWS makes up": VARIABLES + bucket() + guard("bucket = var.a"),
    "a name that AWS completes": VARIABLES + bucket('bucket_prefix = "x-"') + guard("bucket = var.a"),
    "a block for another bucket": bucket('bucket = "x"') + bucket('bucket = "y"', "c")
    + guard("bucket = aws_s3_bucket.c.id"),
    "a block for another bucket whose name is not known": (
        VARIABLES + bucket('bucket = "x"') + bucket("bucket = var.a", "c") + guard("bucket = var.a")
    ),
    "a block without all four flags": pair('"x"', "var.a", VARIABLES).replace(" = true", " = false"),
    "the id of another setting of another bucket": pair(
        '"x"',
        "aws_s3_bucket_versioning.v.id",
        'resource "aws_s3_bucket" "c" {}\n'
        'resource "aws_s3_bucket_versioning" "v" {\n  bucket = aws_s3_bucket.c.id\n}\n',
    ),
    "some of the instances": (
        bucket('for_each = toset(["x", "y"])\n  bucket = each.key')
        + guard('for_each = toset(["x"])\n  bucket = each.key')
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", DIFFERENT)
def test_another_name_is_another_bucket(name: str, tmp_path: Path) -> None:
    result = scan(write(tmp_path, DIFFERENT[name]))
    assert answer(result, "CS-AWS-003", "aws_s3_bucket.b") == "fail"


NOT_TOLD: dict[str, str] = {
    "a name and a variable": pair('"x"', "var.a", VARIABLES),
    "two variables": pair("var.a", "var.b", VARIABLES),
    "a text that the name may be": pair('"app-data"', '"app-${var.a}"', VARIABLES),
    "two texts that may be the same": pair('"app-${var.a}"', '"app-${var.a}-${var.b}"', VARIABLES),
    "one of several names": pair('"x"', 'var.a ? "x" : "y"', VARIABLES),
    "different random parts": pair('"x-${random_id.r.hex}"', '"x-${random_id.other.hex}"', RANDOM),
    "a function that is not evaluated": pair('"x"', "provider::acme::name(var.a)", VARIABLES),
    "another count": bucket('count = 3\n  bucket = "app-${count.index}"')
    + guard('count = 2\n  bucket = "app-${count.index}"'),
    "instances of a collection that is not known": VARIABLES
    + bucket('bucket = "x"')
    + guard("for_each = toset(var.list)\n  bucket = each.key"),
}


@pytest.mark.parametrize("name", ["[[]]", '["x"]', "{ a = 1 }", "5"])
@pytest.mark.parametrize("other", ['"${var.a}x"', "var.a", "module.m.x", '"x"'])
def test_a_bucket_name_that_is_no_text_ends_no_scan(name: str, other: str, tmp_path: Path) -> None:
    """Found by the fuzzer: Terraform refuses such a name, so no setting belongs to that bucket."""
    result = scan(write(tmp_path, pair(name, other, VARIABLES)), Config(), strict=True)
    assert answer(result, "CS-AWS-003", "aws_s3_bucket.b") in {"fail", "unknown"}


@pytest.mark.parametrize("name", NOT_TOLD)
def test_a_name_that_may_be_the_same_is_a_question(name: str, tmp_path: Path) -> None:
    result = scan(write(tmp_path, NOT_TOLD[name]))
    (finding,) = [f for f in result.findings if f.rule_id == "CS-AWS-003"]
    assert finding.status == "unknown"
    assert "aws_s3_bucket_public_access_block.p" in finding.evidence


@pytest.mark.parametrize(
    ("rule", "setting"),
    [
        ("CS-AWS-004", 'resource "aws_s3_bucket_server_side_encryption_configuration" "s" {\n  bucket = %s\n}\n'),
        (
            "CS-AWS-005",
            'resource "aws_s3_bucket_versioning" "s" {\n  bucket = %s\n'
            '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n',
        ),
        ("CS-AWS-006", 'resource "aws_s3_bucket_logging" "s" {\n  bucket        = %s\n  target_bucket = "logs"\n}\n'),
    ],
)
def test_every_rule_about_a_bucket_knows_its_settings(rule: str, setting: str, tmp_path: Path) -> None:
    for number, (name, other, expected) in enumerate(
        (
            ('"app-${var.a}"', '"app-${var.a}"', "nothing"),
            ('"app-${var.a}"', '"else-${var.a}"', "fail"),
            ('"x"', "var.a", "unknown"),
        )
    ):
        text = VARIABLES + bucket(f"bucket = {name}") + setting % other
        assert answer(scan(write(tmp_path / str(number), text)), rule, "aws_s3_bucket.b") == expected, (name, other)


def test_versioning_that_is_not_enabled_is_no_question(tmp_path: Path) -> None:
    """Whichever bucket the setting belongs to, it does not switch versioning on."""
    setting = (
        'resource "aws_s3_bucket_versioning" "s" {\n  bucket = var.a\n'
        '  versioning_configuration {\n    status = "Suspended"\n  }\n}\n'
    )
    result = scan(write(tmp_path, VARIABLES + bucket('bucket = "x"') + setting))
    assert answer(result, "CS-AWS-005") == "fail"


def test_a_value_from_outside_is_no_vpc_that_is_made_here(tmp_path: Path) -> None:
    """The name of a bucket is known before it exists. The id of a VPC is not."""
    text = 'variable "id" {}\nresource "aws_vpc" "v" {}\nresource "aws_flow_log" "f" {\n  vpc_id = var.id\n}\n'
    assert answer(scan(write(tmp_path, text)), "CS-AWS-127") == "fail"


def test_names_link_only_inside_one_root(tmp_path: Path) -> None:
    files = {"one/main.tf": bucket('bucket = "x"'), "two/main.tf": guard('bucket = "x"')}
    assert answer(scan(write(tmp_path, files)), "CS-AWS-003") == "fail"


def test_a_name_of_a_module_belongs_to_one_call(tmp_path: Path) -> None:
    """Two calls of a module have a variable of the same name, and it is not the same value."""
    module = 'variable "name" {}\nvariable "open" {}\n' + bucket('bucket = "x-${var.name}"') + (
        guard('count  = var.open ? 0 : 1\n  bucket = "x-${var.name}"')
    )  # fmt: skip
    calls = 'variable "u" {}\n' + "".join(
        f'module "{name}" {{\n  source = "./m"\n  name   = "${{var.u}}-{name}"\n  open   = {opened}\n}}\n'
        for name, opened in (("a", "true"), ("b", "false"))
    )
    result = scan(write(tmp_path, {"main.tf": calls, "m/main.tf": module}), Config())
    assert answer(result, "CS-AWS-003", "module.b.aws_s3_bucket.b") == "nothing"
    assert answer(result, "CS-AWS-003", "module.a.aws_s3_bucket.b") == "fail"

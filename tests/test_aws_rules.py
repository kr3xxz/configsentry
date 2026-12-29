"""What single AWS rules say about configurations that are easy to judge wrongly. Found in Phase 14.

Every case is a small configuration, a rule and its answer: "fail", "unknown" (needs review) or "nothing".
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from configsentry import Config, scan
from configsentry.models import Finding
from helpers import Files, answer, write

Case = tuple[Files, str, str]


def findings(folder: Path, files: Files, rule: str) -> list[Finding]:
    return [f for f in scan(write(folder, files), Config(), strict=True).findings if f.rule_id == rule]


def hcl(value: Any) -> str:
    """A Python value as a Terraform expression. A text that begins with `=` is an expression itself."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(key)} = {hcl(item)}" for key, item in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(hcl(item) for item in value) + "]"
    if isinstance(value, str) and value.startswith("="):
        return value[1:]
    return json.dumps(value)


def policy(**statement: Any) -> str:
    return f"jsonencode({hcl({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', **statement}]})})"


VARIABLES = 'variable "x" {}\nvariable "y" {}\n'

# --------------------------------------------------------------------------- conditions that narrow a principal


def shared(condition: Any, principal: Any = "*") -> str:
    """The policy of a bucket for everybody, with a condition."""
    with_condition = {} if condition is None else {"Condition": condition}
    text = policy(Principal=principal, Action="s3:GetObject", Resource="arn:aws:s3:::b/*", **with_condition)
    return VARIABLES + f'resource "aws_s3_bucket_policy" "p" {{\n  bucket = "b"\n  policy = {text}\n}}\n'


ROLE = "arn:aws:iam::123456789012:role/reader"
CONDITIONS: dict[str, tuple[Any, str]] = {
    "none": (None, "fail"),
    "an empty one": ({}, "fail"),
    # who asks
    "the organisation": ({"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, "nothing"),
    "the organisation, any spelling of the key": ({"StringEquals": {"AWS:principalorgid": "o-abc123"}}, "nothing"),
    "an organisation from outside": ({"StringEquals": {"aws:PrincipalOrgID": "=var.x"}}, "nothing"),
    "a part of the organisation": (
        {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc123/r-ab12/ou-ab12-1/*"}},
        "nothing",
    ),
    "an account": ({"StringEquals": {"aws:PrincipalAccount": ["123456789012"]}}, "nothing"),
    "a role": ({"ArnEquals": {"aws:PrincipalArn": ROLE}}, "nothing"),
    "roles of an account": ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/*"}}, "nothing"),
    "the topic that sends": ({"ArnLike": {"aws:SourceArn": "arn:aws:sns:*:123456789012:*"}}, "nothing"),
    "the bucket that sends": ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:*:*:reports"}}, "nothing"),
    "the account that sends": ({"StringEquals": {"aws:SourceAccount": "123456789012"}}, "nothing"),
    "an endpoint": ({"StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}, "nothing"),
    "an address": ({"IpAddress": {"aws:SourceIp": "203.0.113.7/32"}}, "nothing"),
    "addresses": ({"IpAddress": {"aws:SourceIp": ["203.0.113.0/24", "198.51.100.0/24"]}}, "nothing"),
    "an address without a length": ({"IpAddress": {"aws:SourceIp": "203.0.113.7"}}, "nothing"),
    "an address if there is one": ({"IpAddressIfExists": {"aws:SourceIp": "203.0.113.7/32"}}, "nothing"),
    "one address that is not known": ({"IpAddress": {"aws:SourceIp": "=\"${var.x}/32\""}}, "nothing"),
    "AWS services": ({"Bool": {"aws:PrincipalIsAWSService": "true"}}, "nothing"),
    "one key among others": (
        {"Bool": {"aws:SecureTransport": "true"}, "StringEquals": {"aws:SourceVpc": "vpc-1a2b3c4d"}},
        "nothing",
    ),
    "a value that no request has": ({"StringEquals": {"aws:SourceVpce": []}}, "nothing"),
    # how the request looks, or what it asks for
    "an encrypted connection": ({"Bool": {"aws:SecureTransport": "true"}}, "fail"),
    "a second factor": ({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, "fail"),
    "a referring page": ({"StringLike": {"aws:Referer": ["https://example.com/*"]}}, "fail"),
    "a prefix": ({"StringLike": {"s3:prefix": "public/*"}}, "fail"),
    "a tag that callers give themselves": ({"StringEquals": {"aws:PrincipalTag/team": "data"}}, "fail"),
    "a user name that every account can have": ({"StringEquals": {"aws:username": "report"}}, "fail"),
    # everybody after all
    "every address": ({"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}, "fail"),
    "every address in two halves": ({"IpAddress": {"aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"]}}, "fail"),
    "one address or every address": ({"IpAddress": {"aws:SourceIp": ["203.0.113.7/32", "::/0"]}}, "fail"),
    "every address but one": ({"NotIpAddress": {"aws:SourceIp": "203.0.113.7/32"}}, "fail"),
    "any organisation": ({"StringLike": {"aws:PrincipalOrgID": "o-*"}}, "fail"),
    "any role of any account": ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/deploy"}}, "fail"),
    "any bucket that sends": ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}}, "fail"),
    "no organisation": ({"StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"}}, "fail"),
    "an organisation if there is one": ({"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc123"}}, "fail"),
    "an organisation, or none at all": ({"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, "fail"),
    "that there is an organisation": ({"Null": {"aws:PrincipalOrgID": "false"}}, "fail"),
    # the files do not tell
    "addresses from outside": ({"IpAddress": {"aws:SourceIp": "=var.x"}}, "unknown"),
    "a pattern from outside": ({"StringLike": {"aws:PrincipalOrgID": "=var.x"}}, "unknown"),
    "a condition from outside": ("=var.x", "unknown"),
    "an operator from outside": ("={(var.x) = {\"aws:SourceIp\" = \"203.0.113.7/32\"}}", "unknown"),
}  # fmt: skip


@pytest.mark.parametrize("name", CONDITIONS)
def test_only_a_condition_about_the_caller_narrows_a_policy_for_everybody(name: str, tmp_path: Path) -> None:
    condition, expected = CONDITIONS[name]
    result = scan(write(tmp_path, shared(condition)), Config(), strict=True)
    assert answer(result, "CS-AWS-002") == expected


def document(arguments: str, more: str = "") -> str:
    return f'data "aws_iam_policy_document" "d" {{\n  statement {{\n{arguments}\n  }}\n{more}}}\n'


EVERYBODY = 'principals {\n type = "*"\n identifiers = ["*"]\n}\n'


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ('test = "StringEquals"\n variable = "aws:PrincipalOrgID"\n values = ["o-abc123"]', "nothing"),
        ('test = "Bool"\n variable = "aws:SecureTransport"\n values = ["true"]', "fail"),
        ('test = "IpAddress"\n variable = "aws:SourceIp"\n values = var.x', "unknown"),
        ('test = var.x\n variable = "aws:SourceIp"\n values = ["203.0.113.7/32"]', "unknown"),
    ],
)
def test_conditions_of_a_policy_document_are_judged_alike(condition: str, expected: str, tmp_path: Path) -> None:
    text = VARIABLES + document(
        f'actions = ["s3:GetObject"]\n resources = ["*"]\n{EVERYBODY}condition {{\n {condition}\n}}\n'
    )
    text += 'resource "aws_s3_bucket_policy" "p" {\n  bucket = "b"\n  policy = data.aws_iam_policy_document.d.json\n}\n'
    text += 'resource "aws_iam_role" "r" {\n  assume_role_policy = data.aws_iam_policy_document.d.json\n}\n'
    text += (
        'resource "aws_opensearch_domain_policy" "o" {\n  domain_name = "o"\n'
        "  access_policies = data.aws_iam_policy_document.d.json\n}\n"
    )
    result = scan(write(tmp_path, text), Config(), strict=True)
    assert [answer(result, rule) for rule in ("CS-AWS-002", "CS-AWS-045", "CS-AWS-121")] == [expected] * 3


def test_a_condition_that_may_not_be_there_is_a_question(tmp_path: Path) -> None:
    text = VARIABLES + document(
        'actions = ["s3:GetObject"]\n resources = ["*"]\n' + EVERYBODY + 'dynamic "condition" {\n for_each = var.x\n'
        ' content {\n  test = "StringEquals"\n  variable = "aws:PrincipalOrgID"\n  values = [condition.value]\n }\n}\n'
    )
    text += 'resource "aws_s3_bucket_policy" "p" {\n  bucket = "b"\n  policy = data.aws_iam_policy_document.d.json\n}\n'
    assert [f.status for f in findings(tmp_path, text, "CS-AWS-002")] == ["unknown"]


# --------------------------------------------------------------------------- policies


def role(statement: str, name: str = "p") -> str:
    return f'resource "aws_iam_policy" "{name}" {{\n  policy = {statement}\n}}\n'


def trust(statement: str) -> str:
    return f'resource "aws_iam_role" "r" {{\n  assume_role_policy = {statement}\n}}\n'


ADMIN = policy(Action="*", Resource="*")
READER = policy(Action="s3:GetObject", Resource="arn:aws:s3:::b/*")
ADMIN_BLOCK = 'actions = ["*"]\n resources = ["*"]'
READER_BLOCK = 'sid = "read"\n actions = ["s3:GetObject"]\n resources = ["arn:aws:s3:::b/*"]'
JSON = "data.aws_iam_policy_document.d.json"
OTHER_ROLE = 'resource "aws_iam_role" "o" {\n  assume_role_policy = "{}"\n}\n'
SERVICE_CONTROL = 'resource "aws_organizations_policy" "s" {\n  name = "s"\n  content = %s\n}\n'

POLICIES: dict[str, Case] = {
    # every action on every resource, in other words
    "an action with two stars": (role(policy(Action="*:*", Resource="*")), "CS-AWS-040", "fail"),
    "every ARN": (role(policy(Action="*", Resource="arn:aws:*:*:*:*")), "CS-AWS-040", "fail"),
    "all but one resource": (role(policy(Action="*", NotResource="arn:aws:s3:::logs/*")), "CS-AWS-040", "fail"),
    "one bucket": (role(policy(Action="*", Resource="arn:aws:s3:::b/*")), "CS-AWS-040", "nothing"),
    "every action on every bucket": (role(policy(Action="*", Resource="arn:aws:s3:::*")), "CS-AWS-046", "fail"),
    "a service on all of its resources": (role(policy(Action="s3:*", Resource="arn:aws:s3:::*")), "CS-AWS-046", "fail"),
    "a service on all of its objects": (
        role(policy(Action="s3:*", Resource=["arn:aws:s3:::*/*"])),
        "CS-AWS-046",
        "fail",
    ),
    "a service on one bucket": (role(policy(Action="s3:*", Resource="arn:aws:s3:::b")), "CS-AWS-046", "nothing"),
    "a service on all but one": (role(policy(Action="s3:*", NotResource="arn:aws:s3:::b")), "CS-AWS-046", "fail"),
    # iam:PassRole
    "PassRole": (role(policy(Action="iam:PassRole", Resource="*")), "CS-AWS-041", "fail"),
    "PassRole, begun": (role(policy(Action="iam:P*", Resource="*")), "CS-AWS-041", "fail"),
    "PassRole, ended": (role(policy(Action="iam:*Role", Resource="*")), "CS-AWS-041", "fail"),
    "PassRole with a question mark": (role(policy(Action="iam:PassRol?", Resource="*")), "CS-AWS-041", "fail"),
    "PassRole in a wide service": (role(policy(Action="i*:Pass*", Resource="*")), "CS-AWS-041", "fail"),
    "another action of IAM": (role(policy(Action="iam:Get*", Resource="*")), "CS-AWS-041", "nothing"),
    "PassRole for every role": (
        role(policy(Action="iam:PassRole", Resource="arn:aws:iam::*:role/*")),
        "CS-AWS-041",
        "fail",
    ),
    "PassRole for every role of an account": (
        role(policy(Action="iam:PassRole", Resource="arn:aws:iam::123456789012:role/*")),
        "CS-AWS-041",
        "fail",
    ),
    "PassRole for some roles": (
        role(policy(Action="iam:PassRole", Resource="arn:aws:iam::123456789012:role/app-*")),
        "CS-AWS-041",
        "nothing",
    ),
    "everything is the business of 040": (role(ADMIN), "CS-AWS-041", "nothing"),
    # a value that comes from another resource is never `*`
    "PassRole for a role of the files": (
        OTHER_ROLE + role(policy(Action="iam:PassRole", Resource="=aws_iam_role.o.arn")),
        "CS-AWS-041",
        "nothing",
    ),
    "every action on a bucket of the files": (
        'resource "aws_s3_bucket" "b" {}\n' + role(policy(Action="*", Resource="=aws_s3_bucket.b.arn")),
        "CS-AWS-040",
        "nothing",
    ),
    "a service on a bucket of the files": (
        'resource "aws_s3_bucket" "b" {}\n'
        + role(policy(Action="s3:*", Resource=["=aws_s3_bucket.b.arn", '="${aws_s3_bucket.b.arn}/*"'])),
        "CS-AWS-046",
        "nothing",
    ),
    "a service on a bucket with a name from outside": (
        VARIABLES + role(policy(Action="s3:*", Resource=['="arn:aws:s3:::${var.x}"', '="arn:aws:s3:::${var.x}/*"'])),
        "CS-AWS-046",
        "nothing",
    ),
    "passing a role with a name from outside": (
        VARIABLES + role(policy(Action="iam:PassRole", Resource='="arn:aws:iam::123456789012:role/${var.x}"')),
        "CS-AWS-041",
        "nothing",
    ),
    "passing every role of an account from outside": (
        VARIABLES + role(policy(Action="iam:PassRole", Resource='="arn:aws:iam::${var.x}:role/*"')),
        "CS-AWS-041",
        "fail",
    ),
    "a resource from outside": (
        VARIABLES + role(policy(Action="s3:*", Resource="=var.x")),
        "CS-AWS-046",
        "unknown",
    ),
    "a role that trusts a role of the files": (
        OTHER_ROLE + trust(policy(Action="sts:AssumeRole", Principal={"AWS": "=aws_iam_role.o.arn"})),
        "CS-AWS-045",
        "nothing",
    ),
    "a role that trusts a value from outside": (
        VARIABLES + trust(policy(Action="sts:AssumeRole", Principal={"AWS": "=var.x"})),
        "CS-AWS-045",
        "unknown",
    ),
    # everybody but one
    "a role that trusts all but one": (
        trust(policy(Action="sts:AssumeRole", NotPrincipal={"AWS": ROLE})),
        "CS-AWS-045",
        "fail",
    ),
    "a bucket for all but one": (
        f'resource "aws_s3_bucket_policy" "p" {{\n  policy = '
        f'{policy(Action="s3:GetObject", Resource="*", NotPrincipal={"AWS": ROLE})}\n}}\n',
        "CS-AWS-002",
        "fail",
    ),
    "a document for all but one": (
        document(
            'actions = ["s3:*"]\n resources = ["*"]\n not_principals {\n type = "AWS"\n'
            f' identifiers = ["{ROLE}"]\n }}'
        )
        + f'resource "aws_s3_bucket_policy" "p" {{\n  policy = {JSON}\n}}\n',
        "CS-AWS-002",
        "fail",
    ),
    "a refusal for all but one": (
        f'resource "aws_s3_bucket_policy" "p" {{\n  policy = '
        f'{policy(Effect="Deny", Action="s3:*", Resource="*", NotPrincipal={"AWS": ROLE})}\n}}\n',
        "CS-AWS-002",
        "nothing",
    ),
    # a policy beside a document
    "a document or a text": (
        VARIABLES + document(READER_BLOCK) + role(f"var.x ? {JSON} : {ADMIN}"),
        "CS-AWS-040",
        "unknown",
    ),
    "a document or a harmless text": (
        VARIABLES + document(READER_BLOCK) + role(f"var.x ? {JSON} : {READER}"),
        "CS-AWS-040",
        "nothing",
    ),
    "an inline policy that is a document or a text": (
        VARIABLES
        + document(READER_BLOCK)
        + 'resource "aws_iam_role_policy" "p" {\n  role = "r"\n  policy = '
        + f"var.x ? {JSON} : {ADMIN}\n}}\n",
        "CS-AWS-042",
        "unknown",
    ),
    "a text that names a document": (
        document(READER_BLOCK) + f"locals {{\n  all = {{ reader = {JSON}, admin = {ADMIN} }}\n}}\n"
        + role("local.all.admin"),
        "CS-AWS-040",
        "fail",
    ),
    "a text in a document": (
        document(READER_BLOCK, f"  source_policy_documents = [{ADMIN}]\n"),
        "CS-AWS-040",
        "fail",
    ),
    "a text that overrides a document": (
        document(READER_BLOCK, f"  override_policy_documents = [{ADMIN}]\n"),
        "CS-AWS-040",
        "fail",
    ),
    "a text in a document, the old way": (document(READER_BLOCK, f"  source_json = {ADMIN}\n"), "CS-AWS-040", "fail"),
    "a document in a document": (
        document(READER_BLOCK, "  source_policy_documents = [data.aws_iam_policy_document.a.json]\n")
        + document(ADMIN_BLOCK).replace('"d"', '"a"'),
        "CS-AWS-040",
        "fail",
    ),
    "a value from outside in a document": (
        VARIABLES + document(READER_BLOCK, "  source_policy_documents = [var.x]\n"),
        "CS-AWS-040",
        "unknown",
    ),
    "a statement that is overridden": (
        document(
            'sid = "read"\n' + ADMIN_BLOCK,
            f"  override_policy_documents = [{policy(Sid='read', Action='s3:Get*', Resource='arn:aws:s3:::b/*')}]\n",
        ),
        "CS-AWS-040",
        "nothing",
    ),
    # what is no permission of an identity
    "the policy of a key": (
        document(
            f'actions = ["kms:*"]\n resources = ["*"]\n principals {{\n type = "AWS"\n identifiers = ["{ROLE}"]\n }}'
        ),
        "CS-AWS-046",
        "nothing",
    ),
    "the policy of an endpoint": (
        document(ADMIN_BLOCK + "\n" + EVERYBODY)
        + f'resource "aws_vpc_endpoint" "e" {{\n  vpc_id = "vpc-1"\n  policy = {JSON}\n}}\n',
        "CS-AWS-040",
        "nothing",
    ),
    "a service control policy": (document(ADMIN_BLOCK) + SERVICE_CONTROL % JSON, "CS-AWS-040", "nothing"),
    "a service control policy in parts": (
        document(READER_BLOCK, "  source_policy_documents = [data.aws_iam_policy_document.a.json]\n")
        + document(ADMIN_BLOCK).replace('"d"', '"a"')
        + SERVICE_CONTROL % JSON,
        "CS-AWS-040",
        "nothing",
    ),
    "a service control policy that is attached, too": (
        document(ADMIN_BLOCK) + SERVICE_CONTROL % JSON + role(JSON),
        "CS-AWS-040",
        "fail",
    ),
    "a boundary": (
        role(ADMIN) + 'resource "aws_iam_role" "r" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n',
        "CS-AWS-040",
        "nothing",
    ),
    "a boundary that is attached, too": (
        role(ADMIN)
        + 'resource "aws_iam_role" "r" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n'
        + 'resource "aws_iam_role_policy_attachment" "a" {\n  role = "r"\n  policy_arn = aws_iam_policy.p.arn\n}\n',
        "CS-AWS-040",
        "fail",
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", POLICIES)
def test_a_policy_is_judged_by_what_it_grants(name: str, tmp_path: Path) -> None:
    files, rule, expected = POLICIES[name]
    assert answer(scan(write(tmp_path, files), Config(), strict=True), rule) == expected


def test_a_policy_is_reported_once(tmp_path: Path) -> None:
    """The document says what is wrong, with its lines; the resources that use it do not say it again."""
    text = document(ADMIN_BLOCK) + role(JSON) + role(JSON, "q")
    assert [f.resource for f in findings(tmp_path, text, "CS-AWS-040")] == ["data.aws_iam_policy_document.d"]


def test_what_is_granted_is_named(tmp_path: Path) -> None:
    texts = {
        "wide": role(policy(Action=["s3:*", "sqs:SendMessage", "sns:*"], Resource="*")),
        "except": role(policy(NotAction=["iam:*", "organizations:*"], Resource="*")),
        "every": role(policy(Action="*", Resource="arn:aws:s3:::*")),
    }
    found = {name: findings(tmp_path / name, text, "CS-AWS-046")[0].message for name, text in texts.items()}
    assert found == {
        "wide": "aws_iam_policy.p grants s3:*, sns:* on every resource",
        "except": "aws_iam_policy.p grants every action except iam:*, organizations:* on every resource",
        "every": "aws_iam_policy.p grants every action on every resource of a service",
    }


ATTACHED = 'resource "aws_iam_role_policy_attachment" "a" {\n  role = "r"\n  policy_arn = %s\n}\n'
PARTITION = 'data "aws_partition" "current" {}\n'
EACH_OF = '"arn:${data.aws_partition.current.partition}:iam::aws:policy/${each.value}"\n  for_each = toset([%s])'


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        (ATTACHED % '"arn:aws:iam::aws:policy/AdministratorAccess"', "fail"),
        (ATTACHED % '"arn:aws-us-gov:iam::aws:policy/AdministratorAccess"', "fail"),
        (
            PARTITION + ATTACHED % '"arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"',
            "fail",
        ),
        (VARIABLES + ATTACHED % '"arn:${var.x}:iam::aws:policy/AdministratorAccess"', "fail"),
        (VARIABLES + ATTACHED % '"arn:aws:iam::aws:policy/${var.x}"', "unknown"),
        (PARTITION + ATTACHED % (EACH_OF % '"ReadOnlyAccess", "SecurityAudit"'), "nothing"),
        (PARTITION + ATTACHED % (EACH_OF % '"ReadOnlyAccess", "AdministratorAccess"'), "unknown"),
        (VARIABLES + ATTACHED % '"arn:aws:iam::aws:policy/${var.x}ReadOnly"', "nothing"),
        (ATTACHED % '"arn:aws:iam::123456789012:policy/AdministratorAccess"', "nothing"),
        (ATTACHED % '"arn:aws:iam::aws:policy/AdministratorAccess-Amplify"', "nothing"),
        (
            'resource "aws_iam_role_policy_attachments_exclusive" "a" {\n  role_name = "r"\n'
            '  policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]\n}\n',
            "fail",
        ),
    ],
)
def test_administrator_access_in_every_spelling(files: str, expected: str, tmp_path: Path) -> None:
    assert answer(scan(write(tmp_path, files), Config(), strict=True), "CS-AWS-044") == expected


# --------------------------------------------------------------------------- the public access block


def block(target: str, flags: str) -> str:
    """A public access block. `flags` has a letter for each: 1 on, 0 off, x unknown, - not written."""
    names = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    values = {"1": "true", "0": "false", "x": "var.x"}
    lines = "".join(f"  {name} = {values[flag]}\n" for name, flag in zip(names, flags, strict=True) if flag != "-")
    if target == "account":
        return f'resource "aws_s3_account_public_access_block" "a" {{\n{lines}}}\n'
    return f'resource "aws_s3_bucket_public_access_block" "p" {{\n  bucket = {target}\n{lines}}}\n'


BUCKET = VARIABLES + 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
OWN = "aws_s3_bucket.b.id"

OTHER_PROVIDER = 'provider "aws" {\n  alias = "o"\n}\n'
BLOCKS: dict[str, tuple[str, str]] = {
    "none": (BUCKET, "fail"),
    "complete": (BUCKET + block(OWN, "1111"), "nothing"),
    "one flag off": (BUCKET + block(OWN, "1101"), "fail"),
    "one flag not written": (BUCKET + block(OWN, "11-1"), "fail"),
    "one flag not known": (BUCKET + block(OWN, "11x1"), "unknown"),
    "one off and one not known": (BUCKET + block(OWN, "x011"), "fail"),
    "the account has all": (BUCKET + block("account", "1111"), "nothing"),
    "the account adds what is missing": (BUCKET + block(OWN, "0011") + block("account", "1111"), "nothing"),
    "each has a part": (BUCKET + block(OWN, "0011") + block("account", "1100"), "nothing"),
    "each has the same part": (BUCKET + block(OWN, "0011") + block("account", "0011"), "fail"),
    "the account may have all": (BUCKET + block("account", "111x"), "unknown"),
    "the account may add what is missing": (BUCKET + block(OWN, "1110") + block("account", "111x"), "unknown"),
    "a block that may be for this bucket": (BUCKET + block("var.y", "1111"), "unknown"),
    "an incomplete block that may be for this bucket": (BUCKET + block("var.y", "1110"), "fail"),
    "one that may be and the account": (BUCKET + block("var.y", "1100") + block("account", "0011"), "unknown"),
    "the account of another provider": (
        BUCKET + OTHER_PROVIDER + block("account", "1111").replace("{\n", "{\n  provider = aws.o\n", 1),
        "unknown",
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", BLOCKS)
def test_all_that_blocks_public_access_is_added_up(name: str, tmp_path: Path) -> None:
    files, expected = BLOCKS[name]
    assert answer(scan(write(tmp_path, files), Config(), strict=True), "CS-AWS-003") == expected


def test_only_what_is_really_off_is_named(tmp_path: Path) -> None:
    text = BUCKET + block(OWN, "0101") + block("account", "1001")
    (finding,) = findings(tmp_path, text, "CS-AWS-003")
    assert finding.message == (
        "aws_s3_bucket.b: public access block aws_s3_bucket_public_access_block.p leaves ignore_public_acls off"
    )
    assert "ignore_public_acls = false" in finding.evidence and "block_public_acls = false" not in finding.evidence


# --------------------------------------------------------------------------- what makes a setting unnecessary, or not


GRANT = (
    '  grant {\n    type = "Group"\n    permissions = ["READ"]\n    uri = "http://acs.amazonaws.com/groups/%s"\n  }\n'
)
LISTENER = 'resource "aws_lb_listener" "l" {\n  load_balancer_arn = %s\n  %s\n  default_action {\n    %s\n  }\n}\n'
FIXED = 'type = "fixed-response"\n    fixed_response {\n      content_type = "text/plain"\n    }'
RULE = (
    'resource "aws_lb_listener_rule" "r" {\n  listener_arn = aws_lb_listener.l.arn\n'
    '  action {\n    type = "%s"\n  }\n  condition {\n  }\n}\n'
)
TEMPLATE = 'resource "aws_launch_template" "t" {\n%s}\n'
REQUIRED = '  metadata_options {\n    http_tokens = "required"\n  }\n'
OPTIONAL = '  metadata_options {\n    http_tokens = "optional"\n  }\n'


def machine(arguments: str) -> str:
    return f'resource "aws_instance" "i" {{\n  ami = "ami-1"\n{arguments}}}\n'


def disk(name: str, arguments: str) -> str:
    return f"  {name} {{\n    {arguments}\n  }}\n"


USES = "  launch_template {\n    id = aws_launch_template.t.id\n  }\n"
ENCRYPTED = "  block_device_mappings {\n    ebs {\n      encrypted = %s\n    }\n  }\n"
WEST = 'provider "aws" {\n  alias = "west"\n}\n'
VOLUME = 'resource "aws_ebs_volume" "v" {\n  availability_zone = "eu-west-1a"\n%s}\n'
BY_DEFAULT = 'resource "aws_ebs_encryption_by_default" "d" {\n%s}\n'
REPOSITORY = 'resource "aws_ecr_repository" "r" {\n  name = "r"\n}\n'
REGISTRY = 'resource "aws_ecr_registry_scanning_configuration" "c" {\n  scan_type = "BASIC"\n%s}\n'
PROTOCOL = (
    'resource "aws_security_group" "g" {\n  ingress {\n    protocol    = %s\n    from_port   = %s\n'
    '    to_port     = %s\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
)
OPEN_PORT = PROTOCOL.replace('["0.0.0.0/0"]', "[%s]").replace("%s", '"tcp"', 1).replace("%s", "22", 2)
SCAN = '  rule {\n    scan_frequency = "%s"\n  }\n'
CLUSTER = (
    'resource "aws_eks_cluster" "c" {\n  name = "c"\n  vpc_config {\n    endpoint_public_access = true\n'
    "    public_access_cidrs = %s\n  }\n}\n"
)


def group(ingress: str) -> str:
    return f'resource "aws_security_group" "g" {{\n  ingress {{\n{ingress}\n  }}\n}}\n'


def ports(protocol: str, low: int, high: int) -> str:
    return group(f'protocol = "{protocol}"\n from_port = {low}\n to_port = {high}\n cidr_blocks = ["0.0.0.0/0"]')


SITUATIONS: dict[str, Case] = {
    "a grant for all users": (
        f'resource "aws_s3_bucket" "b" {{\n{GRANT % "global/AllUsers"}}}\n', "CS-AWS-001", "fail",
    ),
    "a grant for all accounts": (
        f'resource "aws_s3_bucket" "b" {{\n{GRANT % "global/AuthenticatedUsers"}}}\n',
        "CS-AWS-001",
        "fail",
    ),
    "a grant for the logs": (
        f'resource "aws_s3_bucket" "b" {{\n{GRANT % "s3/LogDelivery"}}}\n', "CS-AWS-001", "nothing",
    ),
    "an object lock needs versions": (
        'resource "aws_s3_bucket" "b" {\n  object_lock_enabled = true\n}\n',
        "CS-AWS-005",
        "nothing",
    ),
    "an object lock that is off": (
        'resource "aws_s3_bucket" "b" {\n  object_lock_enabled = false\n}\n',
        "CS-AWS-005",
        "fail",
    ),
    "a lock in a resource of its own": (
        BUCKET + f'resource "aws_s3_bucket_object_lock_configuration" "l" {{\n  bucket = {OWN}\n}}\n',
        "CS-AWS-005",
        "nothing",
    ),
    "a bucket that takes the logs": (
        BUCKET + f'resource "aws_s3_bucket_acl" "l" {{\n  bucket = {OWN}\n  acl = "log-delivery-write"\n}}\n',
        "CS-AWS-006",
        "nothing",
    ),
    "a bucket with another ACL": (
        BUCKET + f'resource "aws_s3_bucket_acl" "l" {{\n  bucket = {OWN}\n  acl = "private"\n}}\n',
        "CS-AWS-006",
        "fail",
    ),
    # listeners
    "plain HTTP": (LISTENER % ('"arn"', 'protocol = "HTTP"', 'type = "forward"'), "CS-AWS-090", "fail"),
    "a fixed answer": (LISTENER % ('"arn"', 'protocol = "HTTP"', FIXED), "CS-AWS-090", "nothing"),
    "a fixed answer, but not for all": (
        LISTENER % ('"arn"', 'protocol = "HTTP"', FIXED) + RULE % "forward",
        "CS-AWS-090",
        "fail",
    ),
    "a fixed answer and a redirect": (
        LISTENER % ('"arn"', 'protocol = "HTTP"', FIXED) + RULE % "redirect",
        "CS-AWS-090",
        "nothing",
    ),
    "a gateway load balancer has no protocol": (
        'resource "aws_lb" "g" {\n  load_balancer_type = "gateway"\n}\n'
        + LISTENER % ("aws_lb.g.arn", "", 'type = "forward"'),
        "CS-AWS-090",
        "nothing",
    ),
    "an application load balancer without a protocol": (
        'resource "aws_lb" "g" {\n  load_balancer_type = "application"\n}\n'
        + LISTENER % ("aws_lb.g.arn", "", 'type = "forward"'),
        "CS-AWS-090",
        "fail",
    ),
    # launch templates
    "IMDSv2 in the template": (TEMPLATE % REQUIRED + machine(USES), "CS-AWS-032", "nothing"),
    "IMDSv2 in the template, by name": (
        TEMPLATE % (REQUIRED + '  name = "t"\n') + machine(USES.replace("id = ", "name = ").replace(".id", ".name")),
        "CS-AWS-032",
        "nothing",
    ),
    "IMDSv1 in the template": (TEMPLATE % OPTIONAL + machine(USES), "CS-AWS-032", "fail"),
    "IMDSv1 in the instance": (TEMPLATE % REQUIRED + machine(USES + OPTIONAL), "CS-AWS-032", "fail"),
    "a template of another project": (
        machine('  launch_template {\n    id = "lt-0123456789abcdef0"\n  }\n'),
        "CS-AWS-032",
        "unknown",
    ),
    "a template of another project, and IMDSv1": (
        machine('  launch_template {\n    id = "lt-0123456789abcdef0"\n  }\n' + OPTIONAL),
        "CS-AWS-032",
        "fail",
    ),
    "encrypted by the template": (TEMPLATE % (ENCRYPTED % "true") + machine(USES), "CS-AWS-034", "nothing"),
    "not encrypted by the template": (TEMPLATE % (ENCRYPTED % "false") + machine(USES), "CS-AWS-034", "fail"),
    "the template says nothing about disks": (TEMPLATE % REQUIRED + machine(USES), "CS-AWS-034", "fail"),
    "disks of a template of another project": (
        machine('  launch_template {\n    name = "web"\n  }\n'),
        "CS-AWS-034",
        "unknown",
    ),
    "the disk of the instance counts": (
        TEMPLATE % (ENCRYPTED % "true") + machine(USES + disk("root_block_device", "encrypted = false")),
        "CS-AWS-034",
        "fail",
    ),
    # disks
    "a disk that is taken away": (
        machine(disk("root_block_device", "encrypted = true") + disk("ebs_block_device", "no_device = true")),
        "CS-AWS-034",
        "nothing",
    ),
    "a disk from a snapshot": (
        machine(disk("root_block_device", "encrypted = true") + disk("ebs_block_device", 'snapshot_id = "snap-1"')),
        "CS-AWS-034",
        "nothing",
    ),
    "a new disk": (
        machine(disk("root_block_device", "encrypted = true") + disk("ebs_block_device", "volume_size = 10")),
        "CS-AWS-034",
        "fail",
    ),
    "encrypted by default": (VOLUME % "" + BY_DEFAULT % "", "CS-AWS-030", "nothing"),
    "encrypted by default in another region": (
        WEST + VOLUME % "" + BY_DEFAULT % "  provider = aws.west\n",
        "CS-AWS-030",
        "fail",
    ),
    "both in the other region": (
        WEST + VOLUME % "  provider = aws.west\n" + BY_DEFAULT % "  provider = aws.west\n",
        "CS-AWS-030",
        "nothing",
    ),
    "encrypted by default, the region is written": (
        VOLUME % "" + BY_DEFAULT % '  region = "us-east-1"\n',
        "CS-AWS-030",
        "unknown",
    ),
    "encrypted by default in a region that the volume is not in": (
        VOLUME % '  region = "eu-west-1"\n' + BY_DEFAULT % '  region = "us-east-1"\n',
        "CS-AWS-030",
        "fail",
    ),
    "encrypted by default in a region that is not known": (
        VARIABLES + VOLUME % "" + BY_DEFAULT % "  region = var.x\n",
        "CS-AWS-030",
        "unknown",
    ),
    "a module with the other region": (
        {
            "main.tf": WEST + BY_DEFAULT % "  provider = aws.west\n"
            + 'module "m" {\n  source = "./m"\n  providers = {\n    aws = aws.west\n  }\n}\n',
            "m/main.tf": VOLUME % "",
        },
        "CS-AWS-030",
        "nothing",
    ),
    "a module with a name of its own for the region": (
        {
            "main.tf": WEST + BY_DEFAULT % "  provider = aws.west\n"
            + 'module "m" {\n  source = "./m"\n  providers = { aws.dst = aws.west }\n}\n',
            "m/main.tf": VOLUME % "  provider = aws.dst\n",
        },
        "CS-AWS-030",
        "nothing",
    ),
    # restored databases
    "a cluster from a point in time": (
        'resource "aws_docdb_cluster" "c" {\n  restore_to_point_in_time {\n    source_cluster_identifier = "s"'
        "\n  }\n}\n",
        "CS-AWS-126",
        "nothing",
    ),
    "a replica of a cluster": (
        'resource "aws_neptune_cluster" "c" {\n  replication_source_identifier = "arn"\n}\n',
        "CS-AWS-126",
        "nothing",
    ),
    "a new cluster": ('resource "aws_docdb_cluster" "c" {\n}\n', "CS-AWS-126", "fail"),
    # keys, images, clusters
    "a key in a store of the customer": (
        'resource "aws_kms_key" "k" {\n  custom_key_store_id = "cks-1"\n}\n',
        "CS-AWS-060",
        "nothing",
    ),
    "images that are scanned by the registry": (
        REPOSITORY + REGISTRY % (SCAN % "SCAN_ON_PUSH"), "CS-AWS-111", "nothing",
    ),
    "images that the registry scans by hand": (REPOSITORY + REGISTRY % (SCAN % "MANUAL"), "CS-AWS-111", "fail"),
    "a registry without a rule": (REPOSITORY + REGISTRY % "", "CS-AWS-111", "fail"),
    "an API for every IPv6 address": (CLUSTER % '["::/0"]', "CS-AWS-070", "fail"),
    "an API for one network": (CLUSTER % '["203.0.113.0/24"]', "CS-AWS-070", "nothing"),
    # ports
    "a database port": (ports("tcp", 5432, 5432), "CS-AWS-013", "fail"),
    "the same port of UDP": (ports("udp", 5000, 6000), "CS-AWS-013", "nothing"),
    "memcached by UDP": (ports("udp", 11211, 11211), "CS-AWS-013", "fail"),
    "an address range of a network that is looked up": (
        'data "aws_vpc" "v" {}\n' + OPEN_PORT % "data.aws_vpc.v.cidr_block",
        "CS-AWS-010",
        "nothing",
    ),
    "an address range that another project puts out": (
        'data "terraform_remote_state" "n" {}\n' + OPEN_PORT % "data.terraform_remote_state.n.outputs.range",
        "CS-AWS-010",
        "unknown",
    ),
    "one port of a protocol from outside": (VARIABLES + PROTOCOL % ("var.x", 22, 22), "CS-AWS-012", "nothing"),
    "every port of a protocol from outside": (VARIABLES + PROTOCOL % ("var.x", 0, 65535), "CS-AWS-012", "unknown"),
    "no ports of a protocol from outside": (VARIABLES + PROTOCOL % ("var.x", 0, 0), "CS-AWS-012", "unknown"),
    "a dynamic block over a product": (
        'resource "aws_security_group" "g" {\n  dynamic "ingress" {\n'
        '    for_each = setproduct([22, 443], ["0.0.0.0/0", "::/0"])\n    content {\n      protocol = "tcp"\n'
        "      from_port = ingress.value[0]\n      to_port = ingress.value[0]\n"
        "      cidr_blocks = [ingress.value[1]]\n    }\n  }\n}\n",
        "CS-AWS-010",
        "fail",
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", SITUATIONS)
def test_a_rule_knows_the_situation(name: str, tmp_path: Path) -> None:
    files, rule, expected = SITUATIONS[name]
    assert answer(scan(write(tmp_path, files), Config(), strict=True), rule) == expected


def test_what_the_instance_says_wins_over_its_template(tmp_path: Path) -> None:
    result = scan(write(tmp_path, TEMPLATE % OPTIONAL + machine(USES + REQUIRED)), Config(), strict=True)
    assert answer(result, "CS-AWS-032", "aws_instance.i") == "nothing"
    assert answer(result, "CS-AWS-032", "aws_launch_template.t") == "fail"


def test_the_open_source_is_named_where_it_is_written(tmp_path: Path) -> None:
    """Only the IPv6 range is open, so the finding points at it and shows nothing else."""
    text = group(
        'protocol = "-1"\nfrom_port = 0\nto_port = 0\ncidr_blocks = ["10.0.0.0/8"]\nipv6_cidr_blocks = ["::/0"]'
    )
    (finding,) = findings(tmp_path, text, "CS-AWS-012")
    assert (finding.location.start_line, finding.evidence) == (7, 'ingress[0].ipv6_cidr_blocks[0] = "::/0"')
    assert finding.message.endswith("allows every port from ::/0")


def test_every_disk_is_a_finding_of_its_own(tmp_path: Path) -> None:
    """With one finding for all of them, a baseline would accept every disk that is added later."""
    first = disk("ebs_block_device", 'device_name = "/dev/sdb"\n    encrypted = false')
    second = disk("ebs_block_device", 'device_name = "/dev/sdc"\n    encrypted = false')
    root = disk("root_block_device", "encrypted = true")
    before = findings(tmp_path / "a", machine(root + first), "CS-AWS-034")
    after = findings(tmp_path / "b", machine(root + first + second), "CS-AWS-034")
    assert len(before) == 1 and len(after) == 2
    assert before[0].fingerprint in {f.fingerprint for f in after}

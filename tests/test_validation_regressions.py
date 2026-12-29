"""Regressions found on real repositories in Phase 7 (parser and rule-language level).

Each test is a small copy of a pattern from the corpora listed in corpora/SOURCES.md. Rule-level
regressions live next to their rule as fixtures (`tests/fixtures/**/near_miss*`).
"""

from __future__ import annotations

from pathlib import Path

from configsentry.config import Config
from configsentry.models import ScanResult, is_unknown
from configsentry.scanner import scan


def _scan(tmp_path: Path, text: str, name: str = "main.tf") -> ScanResult:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return scan(tmp_path, Config(), strict=True)


def _review(result: ScanResult) -> list[str]:
    return sorted(f.rule_id for f in result.findings if f.status == "unknown")


# --------------------------------------------------------------------------- nothing known at all

TEMPLATE_RULE = """
variable "rules" {
  type = map(object({ port = number, cidr = string }))
}

resource "aws_security_group_rule" "this" {
  for_each          = var.rules
  type              = "ingress"
  security_group_id = "sg-0fixture"
  from_port         = each.value.port
  to_port           = each.value.port
  protocol          = "tcp"
  cidr_blocks       = [each.value.cidr]
}
"""


def test_a_rule_template_with_unknown_source_and_unknown_ports_is_not_a_review_item(tmp_path: Path) -> None:
    """terraform-aws-vpc, modules/vpc-endpoints: one templated rule gave four 'needs review' findings."""
    result = _scan(tmp_path, TEMPLATE_RULE)
    assert _review(result) == []
    assert not [f for f in result.findings if f.rule_id in {"CS-AWS-010", "CS-AWS-011", "CS-AWS-012", "CS-AWS-013"}]


def test_one_known_dangerous_half_still_needs_review(tmp_path: Path) -> None:
    known_port = TEMPLATE_RULE.replace("each.value.port", "22")
    assert "CS-AWS-010" in _review(_scan(tmp_path, known_port))
    known_source = TEMPLATE_RULE.replace("[each.value.cidr]", '["0.0.0.0/0"]')
    review = _review(_scan(tmp_path, known_source))
    assert "CS-AWS-010" in review and "CS-AWS-012" in review


def test_a_single_unknown_setting_still_needs_review(tmp_path: Path) -> None:
    text = (
        'variable "public" {}\n\n'
        'resource "aws_db_instance" "db" {\n'
        '  identifier          = "db"\n'
        "  storage_encrypted   = true\n"
        "  publicly_accessible = var.public\n"
        "}\n"
    )
    assert "CS-AWS-020" in _review(_scan(tmp_path, text))


# --------------------------------------------------------------------------- optional object attributes

OPTIONAL_ATTRIBUTE = """
variable "statements" {
  type = list(object({
    sid         = string
    actions     = list(string)
    not_actions = optional(list(string))
    resources   = list(string)
  }))
  default = [
    { sid = "Read", actions = ["s3:GetObject"], resources = ["arn:aws:s3:::cs-fixture/*"] }
  ]
}

data "aws_iam_policy_document" "this" {
  dynamic "statement" {
    for_each = var.statements
    content {
      sid         = statement.value.sid
      actions     = statement.value.actions
      not_actions = statement.value.not_actions
      resources   = statement.value.resources
    }
  }
}
"""


def test_an_attribute_the_object_does_not_have_is_not_set(tmp_path: Path) -> None:
    """terraform-aws-vpc flow-log and s3-bucket table-bucket: `no attribute 'not_actions'` needed review.

    In a valid configuration such an access can only be an optional attribute, and that is null.
    """
    result = _scan(tmp_path, OPTIONAL_ATTRIBUTE)
    document = next(r for r in result.resources if r.type == "data.aws_iam_policy_document")
    statement = document.attributes["statement"][0]
    assert statement["not_actions"] is None and not is_unknown(statement["actions"])
    assert _review(result) == [] and not [f for f in result.findings if f.rule_id == "CS-AWS-046"]


# --------------------------------------------------------------------------- statements nobody can know

UNKNOWN_STATEMENTS = """
variable "extra_statements" {
  type = any
}

data "aws_iam_policy_document" "this" {
  statement {
    sid       = "Read"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::cs-fixture/*"]
  }

  dynamic "statement" {
    for_each = var.extra_statements
    content {
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_policy" "this" {
  name   = "cs-fixture"
  policy = data.aws_iam_policy_document.this.json
}
"""


def test_a_statement_template_without_any_known_content_is_not_a_review_item(tmp_path: Path) -> None:
    """terraform-aws-s3-bucket file-system and table-bucket: 13 'needs review' findings from templates."""
    result = _scan(tmp_path, UNKNOWN_STATEMENTS)
    assert _review(result) == []


def test_a_statement_with_a_known_wildcard_and_an_unknown_rest_still_needs_review(tmp_path: Path) -> None:
    text = UNKNOWN_STATEMENTS.replace("actions   = statement.value.actions", 'actions   = ["*"]')
    assert "CS-AWS-040" in _review(_scan(tmp_path, text))


# --------------------------------------------------------------------------- counted policy documents

COUNTED_DOCUMENT = """
data "aws_caller_identity" "current" {}

variable "create_role" {
  default = true
}

data "aws_iam_policy_document" "assume_role" {
  count = var.create_role ? 1 : 0

  statement {
    sid     = "VPCFlowLogs"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "this" {
  count              = var.create_role ? 1 : 0
  name               = "cs-fixture-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.assume_role[0].json
}
"""


def test_a_counted_policy_document_is_followed_through_its_index(tmp_path: Path) -> None:
    """terraform-aws-vpc and s3-bucket: `data....assume_role[0].json` gave six 'needs review' findings.

    `count = var.create ? 1 : 0` with `[0]` is how most modules make a resource optional.
    """
    result = _scan(tmp_path, COUNTED_DOCUMENT)
    role = next(r for r in result.resources if r.type == "aws_iam_role")
    policy = role.attributes["assume_role_policy"]
    assert is_unknown(policy) and policy.partial is not None, "known apart from the account id in the condition"
    statement = policy.partial["Statement"][0]
    assert statement["Principal"] == {"Service": ["vpc-flow-logs.amazonaws.com"]}
    assert "NotAction" not in statement
    assert _review(result) == [] and not [f for f in result.findings if f.rule_id == "CS-AWS-045"]


def test_a_counted_policy_document_with_a_wildcard_principal_is_still_found(tmp_path: Path) -> None:
    text = COUNTED_DOCUMENT.replace('type        = "Service"', 'type        = "AWS"').replace(
        '["vpc-flow-logs.amazonaws.com"]', '["*"]'
    )
    text = text.replace("    condition {", '    dynamic "condition" {\n      for_each = []\n      content {')
    text = text.replace(
        "      values   = [data.aws_caller_identity.current.account_id]\n    }", "      values   = []\n      }\n    }"
    )
    result = _scan(tmp_path, text)
    assert [f.status for f in result.findings if f.rule_id == "CS-AWS-045"] == ["fail"]


def test_a_rule_template_with_an_unknown_direction_is_not_a_review_item(tmp_path: Path) -> None:
    """terraform-aws-vpc, modules/vpc-endpoints: `type = each.value.type` and everything else from `each`."""
    text = TEMPLATE_RULE.replace('type              = "ingress"', "type              = each.value.type")
    assert _review(_scan(tmp_path, text)) == []
    known = text.replace("[each.value.cidr]", '["0.0.0.0/0"]').replace("each.value.port", "22")
    assert "CS-AWS-010" in _review(_scan(tmp_path, known)), "an open SSH rule of unknown direction needs a look"

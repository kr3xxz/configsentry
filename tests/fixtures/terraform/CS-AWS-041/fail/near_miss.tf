# IAM actions are not case-sensitive, and a prefix wildcard covers PassRole too.
resource "aws_iam_role_policy" "upper_case" {
  name = "upper-case"
  role = "cs-fixture-role"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "IAM:PASSROLE" # expect: CS-AWS-041
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "pass_wildcard" {
  statement {
    actions   = ["iam:Pass*"] # expect: CS-AWS-041
    resources = ["*"]
  }

  statement {
    actions   = ["iam:*"] # expect: CS-AWS-041
    resources = ["*"]
  }
}

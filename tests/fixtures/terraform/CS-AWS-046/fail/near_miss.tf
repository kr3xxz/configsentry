# One whole service hidden among narrower actions; and "everything except IAM".
resource "aws_iam_user_policy" "mixed" {
  name = "mixed"
  user = "cs-fixture-user"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ec2:Describe*", "lambda:*", "cloudwatch:GetMetricData"] # expect: CS-AWS-046
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "power_user" {
  statement {
    effect      = "Allow"
    not_actions = ["iam:*", "organizations:*"] # expect: CS-AWS-046
    resources   = ["*"]
  }
}

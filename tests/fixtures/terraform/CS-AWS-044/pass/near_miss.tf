# A different AWS managed policy whose name merely starts with AdministratorAccess.
resource "aws_iam_role_policy_attachment" "amplify" {
  role       = "cs-fixture-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess-Amplify"
}

# A customer managed policy attached by reference: its ARN is computed, and its content is
# checked where it is defined.
resource "aws_iam_policy" "scoped" {
  name = "scoped"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" }]
  })
}

resource "aws_iam_group_policy_attachment" "by_reference" {
  group      = "cs-fixture-group"
  policy_arn = aws_iam_policy.scoped.arn
}

# Another managed policy found by name.
data "aws_iam_policy" "billing" {
  name = "AWSBillingReadOnlyAccess"
}

resource "aws_iam_role_policy_attachment" "billing" {
  role       = "cs-fixture-role"
  policy_arn = data.aws_iam_policy.billing.arn
}

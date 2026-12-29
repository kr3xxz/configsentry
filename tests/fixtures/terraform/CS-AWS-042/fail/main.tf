resource "aws_iam_role_policy" "inline_admin" {
  name = "inline-admin"
  role = "cs-fixture-role"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*" # expect: CS-AWS-042
      Resource = "*"
    }]
  })
}

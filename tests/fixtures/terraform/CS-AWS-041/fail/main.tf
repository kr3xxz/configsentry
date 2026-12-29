resource "aws_iam_policy" "pass_any_role" {
  name = "pass-any-role"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ec2:RunInstances", "iam:PassRole"] # expect: CS-AWS-041
      Resource = "*"
    }]
  })
}

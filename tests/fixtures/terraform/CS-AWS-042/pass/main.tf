resource "aws_iam_role_policy" "inline_scoped" {
  name = "inline-scoped"
  role = "cs-fixture-role"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage"]
      Resource = "arn:aws:sqs:eu-west-1:123456789012:cs-fixture-queue"
    }]
  })
}

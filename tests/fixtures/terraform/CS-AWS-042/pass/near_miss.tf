# Every action on one bucket, and a deny of everything: neither is an inline admin grant.
resource "aws_iam_user_policy" "one_bucket" {
  name = "one-bucket"
  user = "cs-fixture-user"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "arn:aws:s3:::cs-fixture-bucket/*"
      },
      {
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# A managed (not inline) administrator policy belongs to CS-AWS-040.
resource "aws_iam_policy" "managed_admin" {
  name = "managed-admin"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

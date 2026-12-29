# Reading roles on every resource, denying PassRole, and passing roles under one path.
resource "aws_iam_policy" "near" {
  name = "near"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:ListRoles", "iam:PassedToService"]
        Resource = "*"
      },
      {
        Effect   = "Deny"
        Action   = "iam:PassRole"
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "arn:aws:iam::123456789012:role/deploy/*"
      }
    ]
  })
}

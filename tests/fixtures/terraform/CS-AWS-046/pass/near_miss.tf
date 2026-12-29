# A prefix wildcard is not a whole service; a whole service on one bucket is scoped;
# iam:* is reported by CS-AWS-041 and "*" by CS-AWS-040; a Deny with NotAction is the
# usual "block everything unless MFA" pattern, not a grant.
resource "aws_iam_policy" "near" {
  name = "near"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:Get*", "s3:List*"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "s3:*"
        Resource = ["arn:aws:s3:::cs-fixture-bucket", "arn:aws:s3:::cs-fixture-bucket/*"]
      },
      {
        Effect   = "Allow"
        Action   = "iam:*"
        Resource = "*"
      },
      {
        Effect    = "Deny"
        NotAction = ["iam:ChangePassword", "sts:GetSessionToken"]
        Resource  = "*"
        Condition = {
          BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" }
        }
      }
    ]
  })
}

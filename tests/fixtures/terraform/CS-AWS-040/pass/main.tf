resource "aws_iam_policy" "read_one_bucket" {
  name = "read-one-bucket"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = ["arn:aws:s3:::cs-fixture-bucket", "arn:aws:s3:::cs-fixture-bucket/*"]
      }
    ]
  })
}

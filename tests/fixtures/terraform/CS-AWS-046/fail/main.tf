resource "aws_iam_policy" "all_of_s3" {
  name = "all-of-s3"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:*" # expect: CS-AWS-046
      Resource = "*"
    }]
  })
}

variable "policy_json" {}

# The wildcard hides in a list, and Statement is a single object instead of a list.
resource "aws_iam_policy" "star_in_list" {
  name = "star-in-list"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = {
      Effect   = "Allow"
      Action   = ["s3:GetObject", "*"] # expect: CS-AWS-040
      Resource = ["arn:aws:s3:::cs-fixture/*", "*"]
    }
  })
}

# The policy text comes from a variable without a default: needs review.
resource "aws_iam_policy" "from_variable" {
  name   = "from-variable"
  policy = var.policy_json # expect-unknown: CS-AWS-040
}

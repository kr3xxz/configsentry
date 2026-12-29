# The wildcard is nested under the AWS key.
resource "aws_s3_bucket_policy" "aws_star" {
  bucket = "cs-fixture-policy-a"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" } # expect: CS-AWS-002
      Action    = ["s3:GetObject", "s3:PutObject"]
      Resource  = "arn:aws:s3:::cs-fixture-policy-a/*"
    }]
  })
}

# The policy text is built by a policy document; the bucket policy that uses it is reported.
data "aws_iam_policy_document" "open" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::cs-fixture-policy-b/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}

resource "aws_s3_bucket_policy" "from_document" {
  bucket = "cs-fixture-policy-b"
  policy = data.aws_iam_policy_document.open.json # expect: CS-AWS-002
}

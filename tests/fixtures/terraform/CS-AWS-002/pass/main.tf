resource "aws_s3_bucket_policy" "named_role" {
  bucket = "cs-fixture-policy-private"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::123456789012:role/report-reader" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::cs-fixture-policy-private/*"
    }]
  })
}

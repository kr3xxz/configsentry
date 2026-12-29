# Scenario: a bucket made public by its ACL, the same with a complete public access block,
# a private bucket, and a bucket made public by its policy but with an encryption configuration.
resource "aws_s3_bucket" "public" {
  bucket = "cs-risk-public"
}

resource "aws_s3_bucket_acl" "public" {
  bucket = aws_s3_bucket.public.id
  acl    = "public-read"
}

resource "aws_s3_bucket" "blocked" {
  bucket = "cs-risk-blocked"
}

resource "aws_s3_bucket_acl" "blocked" {
  bucket = aws_s3_bucket.blocked.id
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "blocked" {
  bucket                  = aws_s3_bucket.blocked.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "private" {
  bucket = "cs-risk-private"
}

resource "aws_s3_bucket" "policy_public" {
  bucket = "cs-risk-policy"
}

resource "aws_s3_bucket_policy" "policy_public" {
  bucket = aws_s3_bucket.policy_public.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::cs-risk-policy/*"
    }]
  })
}

resource "aws_s3_bucket_server_side_encryption_configuration" "policy_public" {
  bucket = aws_s3_bucket.policy_public.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

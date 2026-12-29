# Linked by the literal bucket name instead of a reference.
resource "aws_s3_bucket" "by_name" {
  bucket = "cs-fixture-by-name"
}

resource "aws_s3_bucket_public_access_block" "by_name" {
  bucket                  = "cs-fixture-by-name"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Linked through the bucket attribute, flags written as strings.
resource "aws_s3_bucket" "by_attribute" {
  bucket = "cs-fixture-by-attribute"
}

resource "aws_s3_bucket_public_access_block" "by_attribute" {
  bucket                  = aws_s3_bucket.by_attribute.bucket
  block_public_acls       = "true"
  block_public_policy     = "true"
  ignore_public_acls      = "true"
  restrict_public_buckets = "true"
}

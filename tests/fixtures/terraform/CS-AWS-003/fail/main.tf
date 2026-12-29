resource "aws_s3_bucket" "no_block" { # expect: CS-AWS-003
  bucket = "cs-fixture-no-block"
}

resource "aws_s3_bucket" "partial" { # expect: CS-AWS-003
  bucket = "cs-fixture-partial"
}

resource "aws_s3_bucket_public_access_block" "partial" {
  bucket                  = aws_s3_bucket.partial.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}

variable "restrict" {}

# A complete block exists in this module, but it protects a different bucket.
resource "aws_s3_bucket" "other" { # expect: CS-AWS-003
  bucket = "cs-fixture-other"
}

resource "aws_s3_bucket" "covered" {
  bucket = "cs-fixture-covered"
}

resource "aws_s3_bucket_public_access_block" "covered" {
  bucket                  = aws_s3_bucket.covered.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Three flags set, the fourth missing altogether.
resource "aws_s3_bucket" "three_of_four" { # expect: CS-AWS-003
  bucket = "cs-fixture-three"
}

resource "aws_s3_bucket_public_access_block" "three_of_four" {
  bucket              = aws_s3_bucket.three_of_four.id
  block_public_acls   = true
  block_public_policy = true
  ignore_public_acls  = true
}

# One flag depends on a variable without a default: needs review.
resource "aws_s3_bucket" "unknown_flag" { # expect-unknown: CS-AWS-003
  bucket = "cs-fixture-unknown"
}

resource "aws_s3_bucket_public_access_block" "unknown_flag" {
  bucket                  = aws_s3_bucket.unknown_flag.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = var.restrict
}

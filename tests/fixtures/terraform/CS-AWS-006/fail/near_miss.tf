# Logging is configured in this module, but for a different bucket.
resource "aws_s3_bucket" "other" { # expect: CS-AWS-006
  bucket = "cs-fixture-other-unlogged"
}

resource "aws_s3_bucket" "logged" {
  bucket = "cs-fixture-logged"
}

resource "aws_s3_bucket" "log_target" {
  bucket = "cs-fixture-log-target"
}

resource "aws_s3_bucket_logging" "logged" {
  bucket        = aws_s3_bucket.logged.id
  target_bucket = aws_s3_bucket.log_target.id
  target_prefix = "logged/"
}

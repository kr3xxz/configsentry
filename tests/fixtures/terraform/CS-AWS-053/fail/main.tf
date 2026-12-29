resource "aws_cloudtrail" "no_kms" { # expect: CS-AWS-053
  name                       = "cs-fixture-no-kms"
  s3_bucket_name             = "cs-fixture-trail-logs"
  enable_log_file_validation = true
}

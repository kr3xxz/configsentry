resource "aws_cloudtrail" "validated" {
  name                       = "cs-fixture-validated"
  s3_bucket_name             = "cs-fixture-trail-logs"
  enable_log_file_validation = true
}

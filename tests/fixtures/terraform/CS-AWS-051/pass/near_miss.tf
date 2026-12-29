variable "validate" {
  default = true
}

# The value arrives through a variable default.
resource "aws_cloudtrail" "from_default" {
  name                       = "cs-fixture-from-default"
  s3_bucket_name             = "cs-fixture-trail-logs"
  enable_log_file_validation = var.validate
}

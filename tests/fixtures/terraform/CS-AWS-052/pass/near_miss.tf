# enable_logging is optional and defaults to true; other "enable_*" switches are off.
resource "aws_cloudtrail" "implicit" {
  name                          = "cs-fixture-implicit"
  s3_bucket_name                = "cs-fixture-trail-logs"
  enable_log_file_validation    = false
  include_global_service_events = false
}

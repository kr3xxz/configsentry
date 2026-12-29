resource "aws_cloudtrail" "recording" {
  name           = "cs-fixture-recording"
  s3_bucket_name = "cs-fixture-trail-logs"
  enable_logging = true
}

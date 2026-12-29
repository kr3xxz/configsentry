# The flag written as a string, with global service events switched off (a different setting).
resource "aws_cloudtrail" "quoted" {
  name                          = "cs-fixture-quoted"
  s3_bucket_name                = "cs-fixture-trail-logs"
  is_multi_region_trail         = "true"
  include_global_service_events = false
}

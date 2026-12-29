resource "aws_cloudtrail" "all_regions" {
  name                  = "cs-fixture-all-regions"
  s3_bucket_name        = "cs-fixture-trail-logs"
  is_multi_region_trail = true
}

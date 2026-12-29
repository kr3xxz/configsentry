# An organisation trail that still records only its home region.
resource "aws_cloudtrail" "org_single_region" {
  name                  = "cs-fixture-org"
  s3_bucket_name        = "cs-fixture-trail-logs"
  is_organization_trail = true
  is_multi_region_trail = false # expect: CS-AWS-050
}

resource "aws_cloudtrail" "no_validation" { # expect: CS-AWS-051
  name                  = "cs-fixture-no-validation"
  s3_bucket_name        = "cs-fixture-trail-logs"
  is_multi_region_trail = true
}

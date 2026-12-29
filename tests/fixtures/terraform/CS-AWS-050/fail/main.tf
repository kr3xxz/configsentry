resource "aws_cloudtrail" "single_region" { # expect: CS-AWS-050
  name           = "cs-fixture-single-region"
  s3_bucket_name = "cs-fixture-trail-logs"
}

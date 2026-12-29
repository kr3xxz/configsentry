resource "aws_cloudtrail" "paused" {
  name           = "cs-fixture-paused"
  s3_bucket_name = "cs-fixture-trail-logs"
  enable_logging = false # expect: CS-AWS-052
}

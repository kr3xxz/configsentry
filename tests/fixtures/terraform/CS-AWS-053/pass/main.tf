resource "aws_cloudtrail" "kms" {
  name           = "cs-fixture-kms"
  s3_bucket_name = "cs-fixture-trail-logs"
  kms_key_id     = "arn:aws:kms:eu-west-1:123456789012:key/11111111-2222-3333-4444-555555555555"
}

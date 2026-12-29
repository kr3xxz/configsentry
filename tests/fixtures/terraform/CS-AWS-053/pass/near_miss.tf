# The key is a reference: its ARN is only known after apply, but a key is set.
resource "aws_kms_key" "trail" {
  description         = "CloudTrail log encryption"
  enable_key_rotation = true
}

resource "aws_cloudtrail" "kms_by_reference" {
  name           = "cs-fixture-kms-ref"
  s3_bucket_name = "cs-fixture-trail-logs"
  kms_key_id     = aws_kms_key.trail.arn
}

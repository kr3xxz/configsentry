# Logs are encrypted with KMS, but their integrity is still not verifiable.
resource "aws_cloudtrail" "encrypted_not_validated" {
  name                       = "cs-fixture-encrypted"
  s3_bucket_name             = "cs-fixture-trail-logs"
  kms_key_id                 = "arn:aws:kms:eu-west-1:123456789012:key/11111111-2222-3333-4444-555555555555"
  enable_log_file_validation = false # expect: CS-AWS-051
}

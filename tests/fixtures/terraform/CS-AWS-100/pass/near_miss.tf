# SQS-managed encryption is declined because a KMS key is used instead; and a queue that
# sets nothing gets SQS-managed encryption by default.
resource "aws_sqs_queue" "kms_instead" {
  name                    = "cs-fixture-kms-instead"
  sqs_managed_sse_enabled = false
  kms_master_key_id       = "alias/cs-fixture"
}

resource "aws_sqs_queue" "defaults" {
  name = "cs-fixture-defaults"
}

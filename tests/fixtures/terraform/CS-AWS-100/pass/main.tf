resource "aws_sqs_queue" "sse_sqs" {
  name                    = "cs-fixture-sse-sqs"
  sqs_managed_sse_enabled = true
}

resource "aws_sqs_queue" "kms" {
  name              = "cs-fixture-kms"
  kms_master_key_id = "alias/aws/sqs"
}

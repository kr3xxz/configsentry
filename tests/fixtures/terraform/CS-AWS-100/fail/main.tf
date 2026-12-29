resource "aws_sqs_queue" "sse_off" {
  name                    = "cs-fixture-sse-off"
  sqs_managed_sse_enabled = false # expect: CS-AWS-100
}

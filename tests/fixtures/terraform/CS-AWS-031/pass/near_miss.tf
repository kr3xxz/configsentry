# The argument is optional and defaults to true.
resource "aws_ebs_encryption_by_default" "implicit" {}

# Another resource type also has an `enabled` argument; switching that one off is unrelated.
resource "aws_lambda_event_source_mapping" "paused" {
  event_source_arn = "arn:aws:sqs:eu-west-1:123456789012:cs-fixture"
  function_name    = "cs-fixture"
  enabled          = false
}

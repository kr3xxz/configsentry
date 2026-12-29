# Content-based deduplication and a signature version look like security settings, but the
# messages are still stored unencrypted.
resource "aws_sns_topic" "fifo_plain" { # expect: CS-AWS-101
  name                        = "cs-fixture-plain.fifo"
  fifo_topic                  = true
  content_based_deduplication = true
  signature_version           = 2
}

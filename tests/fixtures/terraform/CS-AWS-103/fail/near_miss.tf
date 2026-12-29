# The block exists but is switched off, which selects the AWS-owned key again.
resource "aws_dynamodb_table" "sse_off" {
  name         = "cs-fixture-sse-off"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  server_side_encryption {
    enabled = false # expect: CS-AWS-103
  }
}

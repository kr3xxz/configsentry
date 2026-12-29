resource "aws_dynamodb_table" "owned_key" { # expect: CS-AWS-103
  name         = "cs-fixture-owned-key"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "no_pitr" { # expect: CS-AWS-102
  name         = "cs-fixture-no-pitr"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}

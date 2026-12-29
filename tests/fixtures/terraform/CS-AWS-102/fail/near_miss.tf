# The block is present but switches recovery off; deletion protection does not replace it.
resource "aws_dynamodb_table" "pitr_off" {
  name                        = "cs-fixture-pitr-off"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "id"
  deletion_protection_enabled = true

  attribute {
    name = "id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = false # expect: CS-AWS-102
  }
}

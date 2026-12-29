resource "aws_sns_topic" "encrypted" {
  name              = "cs-fixture-encrypted"
  kms_master_key_id = "alias/aws/sns"
}

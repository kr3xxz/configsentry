# Explicitly symmetric and explicitly not rotated.
resource "aws_kms_key" "symmetric_off" {
  description              = "cs fixture key"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  key_usage                = "ENCRYPT_DECRYPT"
  deletion_window_in_days  = 30
  enable_key_rotation      = false # expect: CS-AWS-060
}

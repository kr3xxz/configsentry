resource "aws_kms_key" "rotated" {
  description         = "cs fixture key"
  enable_key_rotation = true
}

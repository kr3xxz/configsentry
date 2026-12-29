resource "aws_kms_key" "no_rotation" { # expect: CS-AWS-060
  description = "cs fixture key"
}

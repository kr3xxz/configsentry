resource "aws_ebs_encryption_by_default" "off" {
  enabled = false # expect: CS-AWS-031
}

# The account-level default exists in this root but is switched off, so it does not help.
resource "aws_ebs_encryption_by_default" "off" {
  enabled = false
}

resource "aws_ebs_volume" "with_kms_key_only" { # expect: CS-AWS-030
  availability_zone = "eu-west-1a"
  size              = 10
  type              = "gp3"

  tags = {
    encrypted = "true"
  }
}

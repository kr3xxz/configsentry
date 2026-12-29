# Default encryption is enabled for the account in this root, so the volume is encrypted
# even though it does not say so itself.
resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}

resource "aws_ebs_volume" "covered" {
  availability_zone = "eu-west-1a"
  size              = 50
}

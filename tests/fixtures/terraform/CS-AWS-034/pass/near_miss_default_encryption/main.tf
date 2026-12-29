# Default EBS encryption is enabled in this root, so the instance volumes are encrypted
# even without block device settings.
resource "aws_ebs_encryption_by_default" "on" {}

resource "aws_launch_configuration" "covered" {
  name_prefix   = "cs-fixture-"
  image_id      = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}

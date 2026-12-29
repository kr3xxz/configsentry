# The metadata service is switched off altogether, so there is no IMDSv1 to abuse.
resource "aws_launch_configuration" "no_imds" {
  name_prefix   = "cs-fixture-"
  image_id      = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "disabled"
  }
}

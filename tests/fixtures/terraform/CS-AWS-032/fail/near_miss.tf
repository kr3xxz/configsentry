# The block is there and limits the hop count, but never requires a token.
resource "aws_launch_template" "hop_limit_only" {
  name_prefix   = "cs-fixture-"
  image_id      = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  metadata_options { # expect: CS-AWS-032
    http_endpoint               = "enabled"
    http_put_response_hop_limit = 1
  }
}

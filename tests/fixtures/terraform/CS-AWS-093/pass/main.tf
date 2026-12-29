resource "aws_elb" "tls" {
  name               = "cs-fixture-tls"
  availability_zones = ["eu-west-1a"]

  listener {
    instance_port      = 8000
    instance_protocol  = "http"
    lb_port            = 443
    lb_protocol        = "https"
    ssl_certificate_id = "arn:aws:acm:eu-west-1:123456789012:certificate/fixture"
  }
}

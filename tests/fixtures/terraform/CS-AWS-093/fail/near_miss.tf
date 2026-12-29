# Upper case, a second listener next to an HTTPS one, and "internal" set through a variable whose
# default is false.
variable "internal" {
  default = false
}

resource "aws_elb" "mixed" {
  name               = "cs-fixture-mixed"
  availability_zones = ["eu-west-1a"]
  internal           = var.internal

  listener {
    instance_port      = 8000
    instance_protocol  = "http"
    lb_port            = 443
    lb_protocol        = "https"
    ssl_certificate_id = "arn:aws:acm:eu-west-1:123456789012:certificate/fixture"
  }

  listener {
    instance_port     = 8000
    instance_protocol = "http"
    lb_port           = 8080
    lb_protocol       = "HTTP" # expect: CS-AWS-093
  }
}

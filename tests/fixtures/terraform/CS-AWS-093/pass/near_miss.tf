# Plain HTTP on an internal load balancer stays inside the VPC and is not reported; a TCP listener
# may carry TLS end to end; plain HTTP to the instances behind an HTTPS listener is another matter.
resource "aws_elb" "internal" {
  name     = "cs-fixture-internal"
  subnets  = ["subnet-0fixture"]
  internal = true

  listener {
    instance_port     = 8000
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http"
  }
}

resource "aws_elb" "passthrough" {
  name               = "cs-fixture-passthrough"
  availability_zones = ["eu-west-1a"]

  listener {
    instance_port     = 8443
    instance_protocol = "tcp"
    lb_port           = 443
    lb_protocol       = "tcp"
  }
}

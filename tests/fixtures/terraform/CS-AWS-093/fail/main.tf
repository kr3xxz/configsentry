# Found as a miss in TerraGoat (terraform/aws/elb.tf).
resource "aws_elb" "web" {
  name    = "cs-fixture-web"
  subnets = [aws_subnet.public.id]

  listener {
    instance_port     = 8000
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http" # expect: CS-AWS-093
  }
}

resource "aws_subnet" "public" {
  vpc_id     = "vpc-0fixture"
  cidr_block = "10.0.1.0/24"
}

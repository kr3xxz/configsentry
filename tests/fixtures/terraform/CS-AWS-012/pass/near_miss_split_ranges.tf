# The two rules leave the upper quarter of the addresses out.
resource "aws_security_group" "all_ports_incomplete" {
  name = "all_ports-incomplete"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/2"]
  }
}

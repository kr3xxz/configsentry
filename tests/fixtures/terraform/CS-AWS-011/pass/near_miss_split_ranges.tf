# The two rules leave the upper quarter of the addresses out.
resource "aws_security_group" "rdp_incomplete" {
  name = "rdp-incomplete"

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/2"]
  }
}

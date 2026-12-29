resource "aws_security_group" "rdp_vpn" {
  name = "rdp-vpn"

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["198.51.100.0/24"]
  }
}

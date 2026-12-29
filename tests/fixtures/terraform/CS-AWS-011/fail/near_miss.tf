resource "aws_security_group" "target" {
  name = "target"
}

# UDP 3389 is used by RDP as well, and the range starts below the port.
resource "aws_security_group_rule" "rdp_udp_range" {
  type              = "ingress"
  security_group_id = aws_security_group.target.id
  from_port         = 3000
  to_port           = 4000
  protocol          = "udp"
  ipv6_cidr_blocks  = ["::/0"] # expect: CS-AWS-011
}

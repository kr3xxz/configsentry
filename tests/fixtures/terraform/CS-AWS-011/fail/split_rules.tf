# Two rules, one half of the internet each.
resource "aws_security_group" "rdp_two_rules" {
  name = "rdp-two-rules"
}

resource "aws_vpc_security_group_ingress_rule" "rdp_a_low" {
  security_group_id = aws_security_group.rdp_two_rules.id
  cidr_ipv6         = "::/1" # expect: CS-AWS-011
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
}

resource "aws_vpc_security_group_ingress_rule" "rdp_b_high" {
  security_group_id = aws_security_group.rdp_two_rules.id
  cidr_ipv6         = "8000::/1"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
}

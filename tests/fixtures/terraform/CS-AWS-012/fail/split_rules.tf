# Two rules, one half of the internet each.
resource "aws_security_group" "all_ports_two_rules" {
  name = "all_ports-two-rules"
}

resource "aws_vpc_security_group_ingress_rule" "all_ports_a_low" {
  security_group_id = aws_security_group.all_ports_two_rules.id
  cidr_ipv6         = "::/1" # expect: CS-AWS-012
  ip_protocol       = "tcp"
  from_port         = 0
  to_port           = 65535
}

resource "aws_vpc_security_group_ingress_rule" "all_ports_b_high" {
  security_group_id = aws_security_group.all_ports_two_rules.id
  cidr_ipv6         = "8000::/1"
  ip_protocol       = "tcp"
  from_port         = 0
  to_port           = 65535
}

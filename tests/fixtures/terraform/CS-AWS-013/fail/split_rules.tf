# Two rules, one half of the internet each.
resource "aws_security_group" "postgres_two_rules" {
  name = "postgres-two-rules"
}

resource "aws_vpc_security_group_ingress_rule" "postgres_a_low" {
  security_group_id = aws_security_group.postgres_two_rules.id
  cidr_ipv6         = "::/1" # expect: CS-AWS-013
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

resource "aws_vpc_security_group_ingress_rule" "postgres_b_high" {
  security_group_id = aws_security_group.postgres_two_rules.id
  cidr_ipv6         = "8000::/1"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

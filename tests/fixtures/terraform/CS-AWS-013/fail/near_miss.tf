resource "aws_security_group" "target" {
  name = "target"
}

# The range 5000-6000 covers PostgreSQL (5432) and Redshift (5439).
resource "aws_vpc_security_group_ingress_rule" "range" {
  security_group_id = aws_security_group.target.id
  cidr_ipv6         = "::/0" # expect: CS-AWS-013
  from_port         = 5000
  to_port           = 6000
  ip_protocol       = "tcp"
}

# Redis.
resource "aws_security_group_rule" "redis" {
  type              = "ingress"
  security_group_id = aws_security_group.target.id
  from_port         = 6379
  to_port           = 6379
  protocol          = "tcp"
  cidr_blocks       = ["192.168.0.0/16", "0.0.0.0/0"] # expect: CS-AWS-013
}

# No single rule admits the internet here; the rules of one group do so together.

resource "aws_security_group" "two_blocks" {
  name = "two-blocks"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"] # expect: CS-AWS-010
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/1"]
  }
}

# This resource type holds one range per rule, so a split always needs several of them.
resource "aws_security_group" "standalone" {
  name = "standalone"
}

resource "aws_vpc_security_group_ingress_rule" "a_low" {
  security_group_id = aws_security_group.standalone.id
  cidr_ipv4         = "0.0.0.0/1" # expect: CS-AWS-010
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_ingress_rule" "b_high" {
  security_group_id = aws_security_group.standalone.id
  cidr_ipv4         = "128.0.0.0/1"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

# One half on port 22, the other half on a range of ports that includes 22.
resource "aws_security_group" "wider_ports" {
  name = "wider-ports"

  ingress {
    from_port   = 20
    to_port     = 30
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }
}

resource "aws_security_group_rule" "wider_ports_rest" {
  type              = "ingress"
  security_group_id = aws_security_group.wider_ports.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["128.0.0.0/2", "192.0.0.0/2"] # expect: CS-AWS-010
}

variable "protocol" {}

# Every TCP port, written as a range, in the attribute form of ingress.
resource "aws_security_group" "tcp_range" {
  name = "tcp-range"

  ingress = [{
    description      = "all tcp"
    from_port        = 0
    to_port          = 65535
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"] # expect: CS-AWS-012
    ipv6_cidr_blocks = []
    prefix_list_ids  = []
    security_groups  = []
    self             = false
  }]
}

resource "aws_security_group" "target" {
  name = "target"
}

# The word "all" instead of -1, IPv6 source.
resource "aws_security_group_rule" "all_word" {
  type              = "ingress"
  security_group_id = aws_security_group.target.id
  from_port         = 0
  to_port           = 0
  protocol          = "all"
  ipv6_cidr_blocks  = ["::/0"] # expect: CS-AWS-012
}

# The protocol is not known statically: needs review.
resource "aws_vpc_security_group_ingress_rule" "unknown_protocol" {
  security_group_id = aws_security_group.target.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = var.protocol # expect-unknown: CS-AWS-012
}

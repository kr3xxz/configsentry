# Three quarters of the IPv4 addresses are many, but not the whole internet.
resource "aws_security_group" "incomplete" {
  name = "incomplete"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2"]
  }
}

# Half of IPv4 and half of IPv6 do not add up to one of them.
resource "aws_security_group" "mixed_families" {
  name = "mixed-families"

  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/1"]
    ipv6_cidr_blocks = ["8000::/1"]
  }
}

# The two halves are for different ports: SSH is open to one half only.
resource "aws_security_group" "different_ports" {
  name = "different-ports"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }

  ingress {
    from_port   = 2222
    to_port     = 2222
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/1"]
  }
}

# The second half is UDP, which is not SSH.
resource "aws_security_group" "different_protocols" {
  name = "different-protocols"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "udp"
    cidr_blocks = ["128.0.0.0/1"]
  }
}

# One half in each of two groups.
resource "aws_security_group" "low_half" {
  name = "low-half"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }
}

resource "aws_security_group" "high_half" {
  name = "high-half"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/1"]
  }
}

# The second half is outbound.
resource "aws_security_group_rule" "outbound_half" {
  type              = "egress"
  security_group_id = aws_security_group.low_half.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["128.0.0.0/1"]
}

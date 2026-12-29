resource "aws_security_group" "near" {
  name = "near"

  # A private range is not the internet.
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  # 2222 is not 22.
  ingress {
    from_port   = 2222
    to_port     = 2222
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # HTTPS from the internet is a different matter.
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # UDP 22 is not SSH.
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # All ports from the internet is reported once, by CS-AWS-012.
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Outbound SSH to anywhere is not inbound SSH.
resource "aws_security_group_rule" "egress_ssh" {
  type              = "egress"
  security_group_id = aws_security_group.near.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

# The source is another security group, not a CIDR.
resource "aws_security_group_rule" "from_group" {
  type                     = "ingress"
  security_group_id        = aws_security_group.near.id
  source_security_group_id = aws_security_group.near.id
  from_port                = 22
  to_port                  = 22
  protocol                 = "tcp"
}

variable "vpc_cidr" {}

resource "aws_vpc" "main" {
  cidr_block = var.vpc_cidr
}

resource "aws_eip" "nat" {
  domain = "vpc"
}

# Sources that are another resource's own address range or address: unknown in value,
# but never "the whole internet".
resource "aws_security_group" "computed_sources" {
  name = "computed-sources"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.main.cidr_block, "${aws_eip.nat.public_ip}/32"]
  }
}

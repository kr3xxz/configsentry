variable "public" {}

# The public IP comes from the subnet setting, and the open rule is a separate resource.
resource "aws_subnet" "public" {
  vpc_id                  = "vpc-0123456789abcdef0"
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_security_group" "ssh" {
  name = "ssh"
}

resource "aws_security_group_rule" "ssh_world" {
  type              = "ingress"
  security_group_id = aws_security_group.ssh.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

resource "aws_instance" "in_public_subnet" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id # expect: CS-AWS-033
  vpc_security_group_ids = [aws_security_group.ssh.id]
}

# An Elastic IP is attached to an instance that sets nothing itself.
resource "aws_instance" "with_eip" { # expect: CS-AWS-033
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.ssh.id]
}

resource "aws_eip" "with_eip" {
  instance = aws_instance.with_eip.id
  domain   = "vpc"
}

# Whether the instance gets a public IP is not known statically: needs review.
resource "aws_instance" "maybe_public" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = var.public # expect-unknown: CS-AWS-033
  vpc_security_group_ids      = [aws_security_group.ssh.id]
}

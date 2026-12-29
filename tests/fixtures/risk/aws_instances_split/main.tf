resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_internet_gateway" "gw" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.gw.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "split" {
  name   = "split"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]
  }
}

resource "aws_instance" "split" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.public.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.split.id]
}

# The same exposure, written as two rules that hold one range each.
resource "aws_security_group" "two_rules" {
  name   = "two-rules"
  vpc_id = aws_vpc.main.id
}

resource "aws_vpc_security_group_ingress_rule" "a_low" {
  security_group_id = aws_security_group.two_rules.id
  cidr_ipv4         = "0.0.0.0/1"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_ingress_rule" "b_high" {
  security_group_id = aws_security_group.two_rules.id
  cidr_ipv4         = "128.0.0.0/1"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_instance" "two_rules" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.public.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.two_rules.id]
}

# Three quarters of the addresses are not the internet.
resource "aws_security_group" "incomplete" {
  name   = "incomplete"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/2"]
  }
}

resource "aws_instance" "incomplete" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.public.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.incomplete.id]
}

# The default route is split as well: two routes that together send everything to the gateway.
resource "aws_subnet" "split_route" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.2.0/24"
}

resource "aws_route_table" "split_route" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/1"
    gateway_id = aws_internet_gateway.gw.id
  }
}

resource "aws_route" "split_route_high" {
  route_table_id         = aws_route_table.split_route.id
  destination_cidr_block = "128.0.0.0/1"
  gateway_id             = aws_internet_gateway.gw.id
}

resource "aws_route_table_association" "split_route" {
  subnet_id      = aws_subnet.split_route.id
  route_table_id = aws_route_table.split_route.id
}

resource "aws_instance" "split_route" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.split_route.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.split.id]
}

# Half of the addresses leave through the gateway: that is not a default route.
resource "aws_subnet" "half_route" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.3.0/24"
}

resource "aws_route_table" "half_route" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/1"
    gateway_id = aws_internet_gateway.gw.id
  }
}

resource "aws_route_table_association" "half_route" {
  subnet_id      = aws_subnet.half_route.id
  route_table_id = aws_route_table.half_route.id
}

resource "aws_instance" "half_route" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.half_route.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.split.id]
}

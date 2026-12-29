resource "aws_security_group" "web_open" {
  name = "web-open"

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "public_web" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true # expect: CS-AWS-033
  vpc_security_group_ids      = [aws_security_group.web_open.id]
}

resource "aws_security_group" "near" {
  name = "near"

  # 33890 is not 3389.
  ingress {
    from_port   = 33890
    to_port     = 33890
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # The range stops just below 3389.
  ingress {
    from_port   = 3000
    to_port     = 3388
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # SSH is CS-AWS-010, not this rule.
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

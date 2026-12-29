variable "admin_cidr" {}

variable "open_by_default" {
  default = ["0.0.0.0/0"]
}

resource "aws_security_group" "tricky" {
  name = "tricky"

  # A range that covers 22, with a harmless CIDR listed first.
  ingress {
    from_port   = 20
    to_port     = 25
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"] # expect: CS-AWS-010
  }

  # Ports written as strings, protocol as a number, CIDR from a variable default.
  ingress {
    from_port   = "22"
    to_port     = "22"
    protocol    = "6"
    cidr_blocks = var.open_by_default # expect: CS-AWS-010
  }

  # Source not known statically: needs review, not a failure.
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr] # expect-unknown: CS-AWS-010
  }
}

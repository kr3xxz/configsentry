variable "open_cidr" {}

variable "name_prefix" {
  default = "unused"
}

variable "port" {
  default = 22
}

resource "aws_security_group" "this" {
  name = "${var.name_prefix}-sg"

  ingress {
    from_port   = var.port
    to_port     = var.port
    protocol    = "tcp"
    cidr_blocks = [var.open_cidr]
  }
}

output "sg_id" {
  value = aws_security_group.this.id
}

output "sg_name" {
  value = aws_security_group.this.name
}

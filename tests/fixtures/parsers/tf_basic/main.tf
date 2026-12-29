# Basic resources, variables, locals and references.
variable "env" {
  default = "prod"
}

variable "no_default" {}

locals {
  prefix = "acme-${var.env}"
  ports  = [22, 443]
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_s3_bucket" "logs" {
  bucket = "${local.prefix}-logs"
  acl    = var.no_default
  tags = {
    Name = "logs"
    Env  = var.env
  }
} # end-logs

resource "aws_security_group" "web" {
  name = "web"

  ingress {
    from_port   = local.ports[0]
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.no_default]
  }
}

resource "aws_instance" "web" {
  count                  = 2
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.env == "prod" ? "m5.large" : "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]
}

data "aws_ami" "ubuntu" {
  most_recent = true
}

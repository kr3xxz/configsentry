resource "aws_vpc" "silent" { # expect: CS-AWS-127
  cidr_block = "10.0.0.0/16"
}

resource "aws_security_group" "wide_open" {
  name = "wide-open"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"] # expect: CS-AWS-012
  }
}

resource "aws_security_group" "all_ports_split_ranges" {
  name = "all-ports-split-ranges"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"] # expect: CS-AWS-012
  }
}

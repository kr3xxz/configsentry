resource "aws_security_group" "rdp_world" {
  name = "rdp-world"

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # expect: CS-AWS-011
  }
}

resource "aws_security_group" "rdp_split_ranges" {
  name = "rdp-split-ranges"

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"] # expect: CS-AWS-011
  }
}

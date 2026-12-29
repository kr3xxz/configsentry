resource "aws_security_group" "mysql_world" {
  name = "mysql-world"

  ingress {
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # expect: CS-AWS-013
  }
}

resource "aws_security_group" "mysql_split_ranges" {
  name = "mysql-split-ranges"

  ingress {
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"] # expect: CS-AWS-013
  }
}

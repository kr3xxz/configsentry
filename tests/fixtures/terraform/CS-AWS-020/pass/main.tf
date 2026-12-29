resource "aws_db_instance" "private" {
  identifier          = "cs-fixture-private"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = false
}

resource "aws_db_instance" "default_private" {
  identifier     = "cs-fixture-default"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}

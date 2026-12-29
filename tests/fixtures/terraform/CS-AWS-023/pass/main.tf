resource "aws_db_instance" "protected" {
  identifier          = "cs-fixture-protected"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  deletion_protection = true
}

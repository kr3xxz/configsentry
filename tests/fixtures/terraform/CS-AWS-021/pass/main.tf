resource "aws_db_instance" "encrypted" {
  identifier        = "cs-fixture-encrypted"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
}

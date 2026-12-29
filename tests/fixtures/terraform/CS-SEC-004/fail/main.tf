resource "aws_db_instance" "app" {
  identifier        = "cs-fixture-app"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  username          = "app"
  password          = "S3cure-Fixture-Pa55" # expect: CS-SEC-004
}

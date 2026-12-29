resource "aws_db_instance" "two_weeks" {
  identifier              = "cs-fixture-two-weeks"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  backup_retention_period = 14
}

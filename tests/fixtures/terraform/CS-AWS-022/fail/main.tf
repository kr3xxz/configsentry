resource "aws_db_instance" "no_backups" {
  identifier              = "cs-fixture-no-backups"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  backup_retention_period = 0 # expect: CS-AWS-022
}

resource "aws_db_instance" "default_retention" { # expect: CS-AWS-022
  identifier     = "cs-fixture-default-retention"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}

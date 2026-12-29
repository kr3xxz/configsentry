# Exactly seven days meets the threshold; a replica keeps no backups of its own.
resource "aws_db_instance" "one_week" {
  identifier              = "cs-fixture-one-week"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  backup_retention_period = 7
}

resource "aws_db_instance" "replica" {
  identifier          = "cs-fixture-backup-replica"
  instance_class      = "db.t3.micro"
  replicate_source_db = "cs-fixture-one-week"
}

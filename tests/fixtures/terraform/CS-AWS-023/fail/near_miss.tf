# A final snapshot is kept, which looks protective, but deletion itself is not blocked.
resource "aws_db_instance" "snapshot_only" { # expect: CS-AWS-023
  identifier                = "cs-fixture-snapshot-only"
  engine                    = "postgres"
  instance_class            = "db.t3.micro"
  skip_final_snapshot       = false
  final_snapshot_identifier = "cs-fixture-final"
  delete_automated_backups  = false
}

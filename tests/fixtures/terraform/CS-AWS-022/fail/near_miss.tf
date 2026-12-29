# Six days is just below the threshold; the value is written as a string.
resource "aws_rds_cluster" "six_days" {
  cluster_identifier      = "cs-fixture-six-days"
  engine                  = "aurora-postgresql"
  backup_retention_period = "6" # expect: CS-AWS-022
}

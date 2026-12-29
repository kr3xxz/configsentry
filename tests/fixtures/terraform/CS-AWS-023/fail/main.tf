resource "aws_db_instance" "unprotected" { # expect: CS-AWS-023
  identifier     = "cs-fixture-unprotected"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}

resource "aws_rds_cluster" "unprotected" {
  cluster_identifier  = "cs-fixture-unprotected-cluster"
  engine              = "aurora-postgresql"
  deletion_protection = false # expect: CS-AWS-023
}

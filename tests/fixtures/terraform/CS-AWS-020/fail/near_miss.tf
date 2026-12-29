variable "expose" {
  default = true
}

variable "expose_unknown" {}

resource "aws_rds_cluster_instance" "from_default" {
  identifier          = "cs-fixture-cluster-instance"
  cluster_identifier  = "cs-fixture-cluster"
  instance_class      = "db.r6g.large"
  engine              = "aurora-postgresql"
  publicly_accessible = var.expose # expect: CS-AWS-020
}

resource "aws_db_instance" "quoted" {
  identifier          = "cs-fixture-quoted"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  publicly_accessible = "true" # expect: CS-AWS-020
}

resource "aws_db_instance" "unknown" {
  identifier          = "cs-fixture-unknown"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  publicly_accessible = var.expose_unknown # expect-unknown: CS-AWS-020
}

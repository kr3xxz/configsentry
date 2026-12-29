# A KMS key is named, but encryption is still switched off; and an Aurora cluster.
resource "aws_rds_cluster" "provisioned" {
  cluster_identifier = "cs-fixture-cluster"
  engine             = "aurora-postgresql"
  engine_mode        = "provisioned"
  storage_encrypted  = "false" # expect: CS-AWS-021
}

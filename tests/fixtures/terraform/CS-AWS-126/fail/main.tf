resource "aws_neptune_cluster" "plain" {
  cluster_identifier = "cs-fixture-plain"
  engine             = "neptune"
  storage_encrypted  = false # expect: CS-AWS-126
}

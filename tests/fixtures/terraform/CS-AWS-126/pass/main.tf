resource "aws_neptune_cluster" "encrypted" {
  cluster_identifier = "cs-fixture-encrypted"
  engine             = "neptune"
  storage_encrypted  = true
}

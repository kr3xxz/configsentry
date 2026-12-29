resource "aws_redshift_cluster" "private" {
  cluster_identifier  = "cs-fixture-private"
  node_type           = "ra3.xlplus"
  publicly_accessible = false
}

resource "aws_redshift_cluster" "public" {
  cluster_identifier  = "cs-fixture-public"
  node_type           = "ra3.xlplus"
  publicly_accessible = true # expect: CS-AWS-122
}

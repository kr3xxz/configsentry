# The argument is absent. Its default differs between AWS provider versions, so the
# scanner cannot tell: needs review.
resource "aws_redshift_cluster" "default_exposure" { # expect-unknown: CS-AWS-122
  cluster_identifier = "cs-fixture-default"
  node_type          = "ra3.xlplus"
  encrypted          = true
}

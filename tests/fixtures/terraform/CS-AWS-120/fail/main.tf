resource "aws_opensearch_domain" "plain" { # expect: CS-AWS-120
  domain_name    = "cs-fixture-plain"
  engine_version = "OpenSearch_2.11"
}

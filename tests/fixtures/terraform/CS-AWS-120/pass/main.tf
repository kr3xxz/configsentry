resource "aws_opensearch_domain" "encrypted" {
  domain_name    = "cs-fixture-encrypted"
  engine_version = "OpenSearch_2.11"

  encrypt_at_rest {
    enabled = true
  }
}

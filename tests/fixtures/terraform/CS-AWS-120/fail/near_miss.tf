# Traffic between nodes is encrypted, data on disk is not.
resource "aws_elasticsearch_domain" "in_transit_only" {
  domain_name           = "cs-fixture-in-transit"
  elasticsearch_version = "7.10"

  node_to_node_encryption {
    enabled = true
  }

  encrypt_at_rest {
    enabled = false # expect: CS-AWS-120
  }
}

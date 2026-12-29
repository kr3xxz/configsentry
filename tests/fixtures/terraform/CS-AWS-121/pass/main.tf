resource "aws_opensearch_domain" "search" {
  domain_name = "cs-fixture-search"

  access_policies = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:role/search-writer" }
        Action    = "es:ESHttp*"
        Resource  = "arn:aws:es:eu-west-1:123456789012:domain/cs-fixture-search/*"
      }
    ]
  })
}

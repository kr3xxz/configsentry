# Any principal, but only from one address range (a condition narrows it), and a Deny for everyone.
resource "aws_elasticsearch_domain" "logs" {
  domain_name = "cs-fixture-logs"
}

resource "aws_elasticsearch_domain_policy" "logs" {
  domain_name = aws_elasticsearch_domain.logs.domain_name

  access_policies = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "es:ESHttpGet"
        Resource  = "${aws_elasticsearch_domain.logs.arn}/*"
        Condition = { IpAddress = { "aws:SourceIp" = ["203.0.113.0/24"] } }
      },
      {
        Effect    = "Deny"
        Principal = "*"
        Action    = "es:ESHttpDelete"
        Resource  = "${aws_elasticsearch_domain.logs.arn}/*"
      }
    ]
  })
}

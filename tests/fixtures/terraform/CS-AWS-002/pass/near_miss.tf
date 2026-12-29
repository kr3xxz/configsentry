# Any principal, but only inside the organisation (a condition narrows it).
resource "aws_s3_bucket_policy" "org_only" {
  bucket = "cs-fixture-policy-org"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::cs-fixture-policy-org/*"
      Condition = {
        StringEquals = { "aws:PrincipalOrgID" = "o-exampleorgid" }
      }
    }]
  })
}

# The usual "deny plain HTTP" statement names every principal, but it is a Deny.
resource "aws_s3_bucket_policy" "deny_insecure" {
  bucket = "cs-fixture-policy-tls"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = "arn:aws:s3:::cs-fixture-policy-tls/*"
      Condition = {
        Bool = { "aws:SecureTransport" = "false" }
      }
    }]
  })
}

# A service principal is not everyone.
resource "aws_s3_bucket_policy" "cloudfront" {
  bucket = "cs-fixture-policy-cdn"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudfront.amazonaws.com" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::cs-fixture-policy-cdn/*"
    }]
  })
}

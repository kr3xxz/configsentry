variable "bucket" {}

# Every action, but on one resource.
resource "aws_iam_policy" "star_action_scoped_resource" {
  name = "star-action-scoped-resource"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:s3:::cs-fixture-bucket/*"
    }]
  })
}

# A deny of everything is not a grant.
resource "aws_iam_policy" "deny_everything" {
  name = "deny-everything"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# A whole service is CS-AWS-046, not this rule.
resource "aws_iam_policy" "service_wildcard" {
  name = "service-wildcard"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = "*"
    }]
  })
}

# The resource is interpolated around an unknown value, so it can never be exactly "*".
resource "aws_iam_policy" "interpolated_resource" {
  name = "interpolated-resource"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:s3:::${var.bucket}/*"
    }]
  })
}

data "aws_iam_policy_document" "scoped" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "from_scoped_document" {
  name   = "from-scoped-document"
  policy = data.aws_iam_policy_document.scoped.json
}

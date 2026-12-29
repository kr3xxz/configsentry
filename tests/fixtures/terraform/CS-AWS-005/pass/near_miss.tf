# Provider v3 style inline block.
resource "aws_s3_bucket" "inline_on" {
  bucket = "cs-fixture-inline-on"

  versioning {
    enabled = true
  }
}

# Linked by the literal bucket name.
resource "aws_s3_bucket" "by_name" {
  bucket = "cs-fixture-versioned-by-name"
}

resource "aws_s3_bucket_versioning" "by_name" {
  bucket = "cs-fixture-versioned-by-name"

  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Disabled"
  }
}

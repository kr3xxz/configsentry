variable "versioning_state" {}

# A versioning resource exists, but it suspends versioning.
resource "aws_s3_bucket" "suspended" { # expect: CS-AWS-005
  bucket = "cs-fixture-suspended"
}

resource "aws_s3_bucket_versioning" "suspended" {
  bucket = aws_s3_bucket.suspended.id

  versioning_configuration {
    status = "Suspended"
  }
}

# Legacy inline block that switches versioning off.
resource "aws_s3_bucket" "inline_off" { # expect: CS-AWS-005
  bucket = "cs-fixture-inline-off"

  versioning {
    enabled = false
  }
}

# Status comes from a variable without a default: needs review.
resource "aws_s3_bucket" "unknown_state" { # expect-unknown: CS-AWS-005
  bucket = "cs-fixture-unknown-state"
}

resource "aws_s3_bucket_versioning" "unknown_state" {
  bucket = aws_s3_bucket.unknown_state.id

  versioning_configuration {
    status = var.versioning_state
  }
}

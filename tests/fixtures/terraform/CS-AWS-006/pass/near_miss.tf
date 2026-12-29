# Provider v3 style inline block; the target is named by its literal bucket name.
resource "aws_s3_bucket" "inline" {
  bucket = "cs-fixture-logging-inline"

  logging {
    target_bucket = "cs-fixture-logging-inline-target"
    target_prefix = "inline/"
  }
}

resource "aws_s3_bucket" "inline_target" {
  bucket = "cs-fixture-logging-inline-target"
}

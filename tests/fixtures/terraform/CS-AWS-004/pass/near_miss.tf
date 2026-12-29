# Linked by the literal bucket name, not by a reference.
resource "aws_s3_bucket" "by_name" {
  bucket = "cs-fixture-sse-by-name"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "by_name" {
  bucket = "cs-fixture-sse-by-name"

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

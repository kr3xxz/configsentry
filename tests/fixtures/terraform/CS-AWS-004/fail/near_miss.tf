# The encryption configuration below belongs to another bucket.
resource "aws_s3_bucket" "unrelated" { # expect: CS-AWS-004
  bucket = "cs-fixture-unrelated"
}

resource "aws_s3_bucket" "encrypted" {
  bucket = "cs-fixture-encrypted"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "encrypted" {
  bucket = aws_s3_bucket.encrypted.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

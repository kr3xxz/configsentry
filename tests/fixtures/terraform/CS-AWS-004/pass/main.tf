# Provider v3 style: inline block.
resource "aws_s3_bucket" "inline" {
  bucket = "cs-fixture-inline"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

# Provider v4+ style: separate resource.
resource "aws_s3_bucket" "split" {
  bucket = "cs-fixture-split"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "split" {
  bucket = aws_s3_bucket.split.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "alias/cs-fixture"
    }
  }
}

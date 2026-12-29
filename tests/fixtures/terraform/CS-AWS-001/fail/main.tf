resource "aws_s3_bucket" "legacy_inline" {
  bucket = "cs-fixture-public"
  acl    = "public-read" # expect: CS-AWS-001
}

resource "aws_s3_bucket" "site" {
  bucket = "cs-fixture-site"
}

resource "aws_s3_bucket_acl" "site" {
  bucket = aws_s3_bucket.site.id
  acl    = "public-read-write" # expect: CS-AWS-001
}

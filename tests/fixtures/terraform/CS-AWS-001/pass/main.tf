resource "aws_s3_bucket" "private" {
  bucket = "cs-fixture-private"
  acl    = "private"
}

resource "aws_s3_bucket" "no_acl" {
  bucket = "cs-fixture-default"
}

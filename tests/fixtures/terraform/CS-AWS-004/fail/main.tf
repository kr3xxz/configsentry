resource "aws_s3_bucket" "plain" { # expect: CS-AWS-004
  bucket = "cs-fixture-plain"
}

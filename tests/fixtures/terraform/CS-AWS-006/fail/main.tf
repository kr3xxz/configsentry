resource "aws_s3_bucket" "unlogged" { # expect: CS-AWS-006
  bucket = "cs-fixture-unlogged"
}

resource "aws_s3_bucket" "unversioned" { # expect: CS-AWS-005
  bucket = "cs-fixture-unversioned"
}

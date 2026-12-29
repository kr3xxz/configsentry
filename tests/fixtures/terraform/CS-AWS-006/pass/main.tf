resource "aws_s3_bucket" "data" {
  bucket = "cs-fixture-logging-data"
}

# The bucket that receives the logs is not expected to log to itself.
resource "aws_s3_bucket" "logs" {
  bucket = "cs-fixture-logging-logs"
}

resource "aws_s3_bucket_logging" "data" {
  bucket        = aws_s3_bucket.data.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "data/"
}

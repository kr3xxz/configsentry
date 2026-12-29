variable "acl" {
  default = "private"
}

variable "versioning" {
  default = false
}

variable "bucket" {}

resource "aws_s3_bucket" "b" {
  bucket = var.bucket
  acl    = var.acl

  versioning {
    enabled = var.versioning
  }
}

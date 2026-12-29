# Canned ACLs that are not public.
resource "aws_s3_bucket_acl" "logs" {
  bucket = "cs-fixture-logs"
  acl    = "log-delivery-write"
}

resource "aws_s3_bucket_acl" "owner" {
  bucket = "cs-fixture-owner"
  acl    = "bucket-owner-full-control"
}

# A group grant, but to the S3 log delivery group, not to everyone.
resource "aws_s3_bucket_acl" "log_group_grant" {
  bucket = "cs-fixture-grant"

  access_control_policy {
    grant {
      grantee {
        type = "Group"
        uri  = "http://acs.amazonaws.com/groups/s3/LogDelivery"
      }
      permission = "WRITE"
    }

    owner {
      id = "0123456789abcdef"
    }
  }
}

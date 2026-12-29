variable "acl_from_default" {
  default = "authenticated-read"
}

variable "acl_unset" {}

# The value arrives through a variable default.
resource "aws_s3_bucket_acl" "via_default" {
  bucket = "cs-fixture-a"
  acl    = var.acl_from_default # expect: CS-AWS-001
}

# No default: the ACL is not known statically, so this needs review.
resource "aws_s3_bucket_acl" "unknown" {
  bucket = "cs-fixture-b"
  acl    = var.acl_unset # expect-unknown: CS-AWS-001
}

# Public access granted through an explicit grant instead of a canned ACL.
resource "aws_s3_bucket_acl" "grant" {
  bucket = "cs-fixture-c"

  access_control_policy {
    grant {
      grantee {
        type = "Group"
        uri  = "http://acs.amazonaws.com/groups/global/AllUsers" # expect: CS-AWS-001
      }
      permission = "READ"
    }

    owner {
      id = "0123456789abcdef"
    }
  }
}

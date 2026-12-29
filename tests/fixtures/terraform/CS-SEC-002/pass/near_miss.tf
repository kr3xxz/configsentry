# The secret key from the AWS documentation, and forty-character values that are not
# AWS secret keys: a Git commit id and a checksum under ordinary names.
provider "aws" {
  alias      = "docs"
  region     = "eu-west-1"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

resource "aws_ssm_parameter" "release" {
  name  = "/cs-fixture/release"
  type  = "String"
  value = "0123456789abcdef0123456789abcdef01234567"

  tags = {
    commit   = "89abcdef0123456789abcdef0123456789abcdef"
    checksum = "ZmFrZWNoZWNrc3VtZmFrZWNoZWNrc3VtZmFrZWNoZWM="
  }
}

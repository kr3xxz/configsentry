# An explicitly active key that is at least encrypted with a PGP key is still a long-lived key.
resource "aws_iam_access_key" "active_pgp" { # expect: CS-AWS-043
  user    = "cs-fixture-user"
  status  = "Active"
  pgp_key = "keybase:cs_fixture"
}

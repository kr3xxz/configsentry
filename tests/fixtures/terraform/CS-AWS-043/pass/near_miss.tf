# A key that is kept but switched off, and a console password (which is not an access key).
resource "aws_iam_access_key" "retired" {
  user   = "cs-fixture-user"
  status = "Inactive"
}

resource "aws_iam_user_login_profile" "console" {
  user                    = "cs-fixture-user"
  password_reset_required = true
}

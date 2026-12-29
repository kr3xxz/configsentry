resource "aws_iam_role_policy_attachment" "read_only" {
  role       = "cs-fixture-role"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

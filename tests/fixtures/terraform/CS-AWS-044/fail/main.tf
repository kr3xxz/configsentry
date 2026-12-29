resource "aws_iam_role_policy_attachment" "admin" {
  role       = "cs-fixture-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess" # expect: CS-AWS-044
}

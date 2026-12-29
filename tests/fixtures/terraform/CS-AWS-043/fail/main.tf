resource "aws_iam_user" "deployer" {
  name = "deployer"
}

resource "aws_iam_access_key" "deployer" { # expect: CS-AWS-043
  user = aws_iam_user.deployer.name
}

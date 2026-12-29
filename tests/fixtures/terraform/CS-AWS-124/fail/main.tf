resource "aws_efs_file_system" "plain" { # expect: CS-AWS-124
  creation_token = "cs-fixture-plain"
}

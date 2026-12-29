resource "aws_ecr_repository" "no_scan" { # expect: CS-AWS-111
  name = "cs-fixture/no-scan"
}

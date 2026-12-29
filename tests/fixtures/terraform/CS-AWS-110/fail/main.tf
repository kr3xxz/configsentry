resource "aws_ecr_repository" "default_mutable" { # expect: CS-AWS-110
  name = "cs-fixture/default-mutable"
}

resource "aws_ecr_repository" "explicit_mutable" {
  name                 = "cs-fixture/explicit-mutable"
  image_tag_mutability = "MUTABLE" # expect: CS-AWS-110
}

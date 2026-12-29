resource "aws_ecr_repository" "immutable" {
  name                 = "cs-fixture/immutable"
  image_tag_mutability = "IMMUTABLE"
}

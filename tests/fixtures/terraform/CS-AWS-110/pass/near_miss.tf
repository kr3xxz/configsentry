# Immutable with an exclusion filter for a few floating tags is still immutable by default.
resource "aws_ecr_repository" "immutable_with_exclusion" {
  name                 = "cs-fixture/immutable-with-exclusion"
  image_tag_mutability = "IMMUTABLE_WITH_EXCLUSION"

  image_tag_mutability_exclusion_filter {
    filter      = "latest*"
    filter_type = "WILDCARD"
  }
}

# The key from the AWS documentation, an IAM user id (AIDA...), a lower-case look-alike
# and a longer token that merely contains the prefix.
resource "aws_ssm_parameter" "notes" {
  name  = "/cs-fixture/notes"
  type  = "String"
  value = "docs use AKIAIOSFODNN7EXAMPLE; user id AIDAFIXTUREFIXTURE01; akiafixturefixture01; XAKIAFIXTUREFIXTURE0123"
}

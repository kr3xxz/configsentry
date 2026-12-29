# Found as a miss in TerraGoat (terraform/aws/es.tf): the access policy of the domain allows
# every AWS principal. As for bucket policies, the finding is reported where the document is used.
resource "aws_elasticsearch_domain" "logs" {
  domain_name = "cs-fixture-logs"
}

data "aws_iam_policy_document" "open" {
  statement {
    actions = ["es:*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    resources = ["*"]
  }
}

resource "aws_elasticsearch_domain_policy" "logs" {
  domain_name     = aws_elasticsearch_domain.logs.domain_name
  access_policies = data.aws_iam_policy_document.open.json # expect: CS-AWS-121
}

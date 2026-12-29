# The trust policy is JSON in a heredoc with a bare "*" principal.
resource "aws_iam_role" "heredoc_star" {
  name               = "heredoc-star" # expect: CS-AWS-045 +7
  assume_role_policy = <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sts:AssumeRole"
    }
  ]
}
JSON
}

# The trust policy comes from a policy document; the role that uses it is reported.
data "aws_iam_policy_document" "trust_anyone" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}

resource "aws_iam_role" "from_document" {
  name               = "from-document"
  assume_role_policy = data.aws_iam_policy_document.trust_anyone.json # expect: CS-AWS-045
}

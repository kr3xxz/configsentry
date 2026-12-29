resource "aws_iam_policy" "admin_jsonencode" {
  name = "admin-jsonencode"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*" # expect: CS-AWS-040
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_policy" "admin_heredoc" {
  name   = "admin-heredoc" # expect: CS-AWS-040 +8
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Everything",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
POLICY
}

data "aws_iam_policy_document" "admin" {
  statement {
    effect    = "Allow"
    actions   = ["*"] # expect: CS-AWS-040
    resources = ["*"]
  }
}

# The statement is reported once, at the document, not again here.
resource "aws_iam_policy" "from_document" {
  name   = "from-document"
  policy = data.aws_iam_policy_document.admin.json
}

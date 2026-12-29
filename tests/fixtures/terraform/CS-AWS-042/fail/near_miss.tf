# The inline policy sits in a block of the role itself, next to a harmless one.
resource "aws_iam_role" "with_inline_block" {
  name               = "with-inline-block"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  inline_policy {
    name = "read-logs"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "logs:GetLogEvents", Resource = "*" }]
    })
  }

  inline_policy {
    name = "everything"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["*"] # expect: CS-AWS-042
        Resource = ["*"]
      }]
    })
  }
}

resource "aws_iam_group_policy" "group_admin" {
  name  = "group-admin" # expect: CS-AWS-042 +8
  group = "cs-fixture-group"
  policy = <<EOT
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOT
}

variable "extra_cidrs" {
  type = list(string)
}

variable "rules" {
  default = [
    { port = 80, cidr = "10.0.0.0/8" },
    { port = 22, cidr = "0.0.0.0/0" },
  ]
}

variable "unknown_rules" {}

variable "enabled" {
  default = false
}

locals {
  base_tags = { Team = "sec" }
  cidrs     = concat(var.extra_cidrs, ["0.0.0.0/0"])
  upper     = [for p in ["a", "b"] : upper(p)]
  by_port   = { for r in var.rules : tostring(r.port) => r.cidr }
}

resource "aws_iam_policy" "admin" {
  name = "admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
      { # second-statement
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:aws:s3:::${var.unknown_rules}/*"
      }
    ]
  })
}

resource "aws_iam_role" "heredoc" {
  name               = "r"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "*"},
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
} # end-heredoc-role

resource "aws_security_group" "dyn" {
  name = "dyn"
  tags = merge(local.base_tags, { Name = "dyn" })

  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port   = ingress.value.port
      to_port     = ingress.value.port
      protocol    = "tcp"
      cidr_blocks = [ingress.value.cidr]
    }
  }

  dynamic "egress" {
    for_each = var.unknown_rules
    iterator = rule
    content {
      from_port   = rule.value.port
      to_port     = 0
      protocol    = "-1"
      cidr_blocks = local.cidrs
    }
  }
}

resource "aws_s3_bucket" "disabled" {
  count  = var.enabled ? 1 : 0
  bucket = "never-created"
}

resource "aws_s3_bucket" "maybe" {
  count  = var.unknown_rules ? 1 : 0
  bucket = lower("MiXeD")
  acl    = lookup({ a = "private" }, "a", "public-read")
}

data "aws_iam_policy_document" "doc" {
  statement {
    sid       = "AllowAll"
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.maybe.arn]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}

resource "aws_iam_policy" "from_doc" {
  name   = "from-doc"
  policy = data.aws_iam_policy_document.doc.json
}

output "upper" {
  value = local.upper
}

output "by_port" {
  value = local.by_port
}

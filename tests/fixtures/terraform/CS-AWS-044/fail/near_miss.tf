# The managed policy is looked up by name and attached to a user.
data "aws_iam_policy" "admin" {
  name = "AdministratorAccess"
}

resource "aws_iam_user_policy_attachment" "via_lookup" {
  user       = "cs-fixture-user"
  policy_arn = data.aws_iam_policy.admin.arn # expect: CS-AWS-044
}

# Listed among other managed policies on the role itself, in the GovCloud partition.
resource "aws_iam_role" "with_managed_list" {
  name = "with-managed-list"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  managed_policy_arns = [
    "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess",
    "arn:aws-us-gov:iam::aws:policy/AdministratorAccess", # expect: CS-AWS-044
  ]
}

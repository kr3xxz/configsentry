# Encryption-looking settings that are not secrets encryption: a KMS key for the log group
# and a tag.
resource "aws_cloudwatch_log_group" "eks" {
  name       = "/aws/eks/cs-fixture/cluster"
  kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/11111111-2222-3333-4444-555555555555"
}

resource "aws_eks_cluster" "tagged_only" { # expect: CS-AWS-071
  name     = "cs-fixture-tagged"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = false
  }

  tags = {
    encryption_config = "secrets"
  }
}

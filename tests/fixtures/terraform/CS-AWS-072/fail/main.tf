resource "aws_eks_cluster" "no_logs" { # expect: CS-AWS-072
  name     = "cs-fixture-no-logs"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = false
  }
}

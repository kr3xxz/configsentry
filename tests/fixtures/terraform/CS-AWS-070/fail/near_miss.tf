variable "public" {}

# Private access is on as well, but the public endpoint is still open to everyone.
resource "aws_eks_cluster" "both_endpoints" {
  name     = "cs-fixture-both"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids              = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_private_access = true
    endpoint_public_access  = true
    public_access_cidrs     = ["0.0.0.0/0"] # expect: CS-AWS-070
  }
}

# Whether the public endpoint is on is not known statically: needs review.
resource "aws_eks_cluster" "unknown_endpoint" {
  name     = "cs-fixture-unknown"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = var.public # expect-unknown: CS-AWS-070
  }
}

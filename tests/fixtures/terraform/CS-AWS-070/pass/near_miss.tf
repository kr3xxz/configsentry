# The public endpoint is on, but only two office ranges may reach it.
resource "aws_eks_cluster" "restricted_public" {
  name     = "cs-fixture-restricted"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = true
    public_access_cidrs    = ["203.0.113.0/24", "198.51.100.7/32"]
  }
}

# Three quarters of the addresses: a careless list, but not the whole internet.
resource "aws_eks_cluster" "incomplete_union" {
  name     = "cs-fixture-incomplete-union"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/1", "128.0.0.0/2"]
  }
}

resource "aws_eks_cluster" "default_endpoint" {
  name     = "cs-fixture-default-endpoint"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config { # expect: CS-AWS-070
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
  }
}

resource "aws_eks_cluster" "split_public_ranges" {
  name     = "cs-fixture-split-ranges"
  role_arn = "arn:aws:iam::123456789012:role/eks-cluster"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = ["0.0.0.0/1", "128.0.0.0/1"] # expect: CS-AWS-070
  }
}

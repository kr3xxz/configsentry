# Control plane logging is on, but the audit log is not among the enabled types.
resource "aws_eks_cluster" "no_audit" { # expect: CS-AWS-072
  name                      = "cs-fixture-no-audit"
  role_arn                  = "arn:aws:iam::123456789012:role/eks-cluster"
  enabled_cluster_log_types = ["api", "scheduler", "controllerManager"]

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = false
  }
}

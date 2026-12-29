# Only the audit log is enabled, which is the one that matters for this rule.
resource "aws_eks_cluster" "audit_only" {
  name                      = "cs-fixture-audit-only"
  role_arn                  = "arn:aws:iam::123456789012:role/eks-cluster"
  enabled_cluster_log_types = ["audit"]

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
    endpoint_public_access = false
  }
}

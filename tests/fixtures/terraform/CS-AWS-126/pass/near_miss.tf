# Restored from a snapshot: the encryption state comes from the snapshot.
resource "aws_docdb_cluster" "restored" {
  cluster_identifier  = "cs-fixture-restored"
  snapshot_identifier = "cs-fixture-snapshot"
}

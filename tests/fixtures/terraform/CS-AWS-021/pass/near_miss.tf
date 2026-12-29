# A read replica and a snapshot restore inherit encryption from their source, and
# Aurora Serverless v1 is always encrypted, so the flag may be absent.
resource "aws_db_instance" "replica" {
  identifier          = "cs-fixture-replica"
  instance_class      = "db.t3.micro"
  replicate_source_db = "cs-fixture-encrypted"
}

resource "aws_db_instance" "restored" {
  identifier          = "cs-fixture-restored"
  instance_class      = "db.t3.micro"
  snapshot_identifier = "rds:cs-fixture-2026-01-01"
}

resource "aws_rds_cluster" "serverless_v1" {
  cluster_identifier = "cs-fixture-serverless"
  engine             = "aurora-mysql"
  engine_mode        = "serverless"
}

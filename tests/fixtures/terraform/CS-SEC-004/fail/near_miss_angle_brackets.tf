# Regression (found by the hostile-output test in Phase 6): a password that contains "<" and ">"
# is still a password. Only a whole placeholder token such as <your-password> is skipped.
resource "aws_db_instance" "angle" {
  identifier        = "cs-fixture-angle"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  username          = "app"
  password          = "Fx7<Qz>9!mLp2&vB" # expect: CS-SEC-004
}

resource "aws_redshift_cluster" "angle" {
  cluster_identifier = "cs-fixture-angle"
  node_type          = "dc2.large"
  master_username    = "admin"
  master_password    = "k<7!Zq2>mVx81Rd" # expect: CS-SEC-004
}

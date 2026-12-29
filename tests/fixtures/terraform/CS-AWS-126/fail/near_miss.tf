# DocumentDB with a master password from a variable but without the encryption flag.
variable "docdb_password" {
  sensitive = true
}

resource "aws_docdb_cluster" "no_flag" { # expect: CS-AWS-126
  cluster_identifier = "cs-fixture-docdb"
  master_username    = "cs_admin"
  master_password    = var.docdb_password
}

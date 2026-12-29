variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_db_instance" "app" {
  identifier        = "cs-fixture-app"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  username          = "app"
  password          = var.db_password
}

resource "aws_db_instance" "managed" {
  identifier                  = "cs-fixture-managed"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  storage_encrypted           = true
  username                    = "app"
  manage_master_user_password = true
}

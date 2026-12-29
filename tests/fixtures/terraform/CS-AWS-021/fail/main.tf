resource "aws_db_instance" "no_flag" { # expect: CS-AWS-021
  identifier     = "cs-fixture-no-flag"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}

resource "aws_db_instance" "flag_off" {
  identifier        = "cs-fixture-flag-off"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = false # expect: CS-AWS-021
}

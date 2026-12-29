resource "aws_db_instance" "public" {
  identifier          = "cs-fixture-public"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  publicly_accessible = true # expect: CS-AWS-020
}

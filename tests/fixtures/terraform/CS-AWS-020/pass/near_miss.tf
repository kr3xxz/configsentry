# "public" appears in names and tags only; the flag itself is off.
resource "aws_db_instance" "public_website_db" {
  identifier          = "public-website-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = false
  apply_immediately   = true

  tags = {
    publicly_accessible = "true"
  }
}

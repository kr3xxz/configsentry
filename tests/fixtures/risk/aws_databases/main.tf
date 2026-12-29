# Scenario: the same unencrypted database three times: reachable from the internet, private,
# and public-addressed but guarded by a security group that only admits the office.
resource "aws_security_group" "db_open" {
  name = "db-open"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "db_office" {
  name = "db-office"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }
}

resource "aws_db_instance" "public_db" {
  identifier              = "cs-risk-public"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  publicly_accessible     = true
  vpc_security_group_ids  = [aws_security_group.db_open.id]
  backup_retention_period = 7
  deletion_protection     = true
}

resource "aws_db_instance" "private_db" {
  identifier              = "cs-risk-private"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  vpc_security_group_ids  = [aws_security_group.db_office.id]
  backup_retention_period = 7
  deletion_protection     = true
}

resource "aws_db_instance" "guarded_db" {
  identifier              = "cs-risk-guarded"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  publicly_accessible     = true
  vpc_security_group_ids  = [aws_security_group.db_office.id]
  backup_retention_period = 7
  deletion_protection     = true
}

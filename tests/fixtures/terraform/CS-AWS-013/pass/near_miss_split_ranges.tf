# The two rules leave the upper quarter of the addresses out.
resource "aws_security_group" "postgres_incomplete" {
  name = "postgres-incomplete"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/2"]
  }
}

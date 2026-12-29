# The literal sits in a variable default and in a local; and a password inside a URL.
variable "db_password" {
  type    = string
  default = "Winter2026!rds" # expect: CS-SEC-004
}

locals {
  region    = "eu-west-1"
  api_token = "q8Zr2mVx7LpT4wNc" # expect: CS-SEC-004
}

resource "aws_ssm_parameter" "database_url" {
  name  = "/cs-fixture/database-url"
  type  = "String"
  value = "postgres://app:Hx7pQ2vL9sTz@db.internal.example.org:5432/app" # expect: CS-SEC-004
}

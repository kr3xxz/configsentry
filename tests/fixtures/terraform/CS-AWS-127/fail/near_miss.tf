# A flow log exists, but for one subnet of another VPC.
resource "aws_vpc" "other" { # expect: CS-AWS-127
  cidr_block = "10.1.0.0/16"
}

resource "aws_vpc" "partly_logged" { # expect: CS-AWS-127
  cidr_block = "10.2.0.0/16"
}

resource "aws_subnet" "one" {
  vpc_id     = aws_vpc.partly_logged.id
  cidr_block = "10.2.1.0/24"
}

resource "aws_flow_log" "subnet_only" {
  subnet_id            = aws_subnet.one.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::cs-fixture-flow-logs"
}

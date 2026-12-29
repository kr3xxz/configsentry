resource "aws_ebs_volume" "no_flag" { # expect: CS-AWS-030
  availability_zone = "eu-west-1a"
  size              = 50
}

resource "aws_ebs_volume" "flag_off" {
  availability_zone = "eu-west-1a"
  size              = 50
  encrypted         = false # expect: CS-AWS-030
}

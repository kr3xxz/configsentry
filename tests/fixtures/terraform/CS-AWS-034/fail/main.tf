resource "aws_instance" "no_root_block" { # expect: CS-AWS-034
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}

resource "aws_instance" "root_unencrypted" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  root_block_device {
    volume_size = 30
    encrypted   = false # expect: CS-AWS-034
  }
}

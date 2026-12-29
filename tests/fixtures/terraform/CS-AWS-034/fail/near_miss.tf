# The root volume is encrypted, the second data volume is not.
resource "aws_instance" "one_data_volume_plain" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = true
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 100
    encrypted   = true
  }

  ebs_block_device { # expect: CS-AWS-034
    device_name = "/dev/sdg"
    volume_size = 100
  }
}

# The key hides in a start-up script inside a heredoc.
resource "aws_instance" "bootstrap" {
  ami           = "ami-0123456789abcdef0" # expect: CS-SEC-001 +5
  instance_type = "t3.micro"
  user_data     = <<EOF
#!/bin/bash
export AWS_DEFAULT_REGION=eu-west-1
export AWS_ACCESS_KEY_ID=AKIAFIXTUREFIXTURE02
aws s3 ls
EOF
}

# Written into a credentials file by a start-up script.
resource "aws_instance" "bootstrap" {
  ami           = "ami-0123456789abcdef0" # expect: CS-SEC-002 +6
  instance_type = "t3.micro"
  user_data     = <<EOF
#!/bin/bash
cat > /root/.aws/credentials <<CREDS
[default]
aws_secret_access_key = FiXtUrEsEcReTkEy0123456789abcdefABCDEF/+
CREDS
EOF
}

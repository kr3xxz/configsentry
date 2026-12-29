resource "aws_efs_file_system" "encrypted" {
  creation_token = "cs-fixture-encrypted"
  encrypted      = true
}

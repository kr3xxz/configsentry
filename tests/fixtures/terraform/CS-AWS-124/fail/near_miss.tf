# In-transit protection is enforced elsewhere; the file system itself is explicitly not
# encrypted at rest.
resource "aws_efs_file_system" "explicit_off" {
  creation_token   = "cs-fixture-explicit-off"
  performance_mode = "generalPurpose"
  encrypted        = false # expect: CS-AWS-124
}

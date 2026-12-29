# The scanning block is present but switched off.
resource "aws_ecr_repository" "scan_off" {
  name = "cs-fixture/scan-off"

  image_scanning_configuration {
    scan_on_push = false # expect: CS-AWS-111
  }
}

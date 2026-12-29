resource "aws_codebuild_source_credential" "github" {
  auth_type   = "PERSONAL_ACCESS_TOKEN"
  server_type = "GITHUB"
  token       = "ghp_FIXTUREfixtureFIXTUREfixtureFIXTURE0" # expect: CS-SEC-005
}

# Placeholders, references to where the secret lives, and names that only mention a
# secret word.
resource "aws_ssm_parameter" "settings" {
  name  = "/cs-fixture/settings"
  type  = "String"
  value = "no secrets here"

  tags = {
    password        = "changeme"
    api_key         = "<REPLACE_ME>"
    token           = "$${GITHUB_TOKEN}"
    secret          = "/run/secrets/app"
    client_secret   = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:app-AbCdEf"
    private_key     = "deploy_key.pem"
    password_length = "16"
    secret_name     = "prod/db/main"
    token_ttl       = "3600s"
    kms_key_id      = "alias/app"
    key_name        = "deployer"
  }
}

resource "aws_ssm_parameter" "plain_url" {
  name  = "/cs-fixture/plain-url"
  type  = "String"
  value = "postgres://db.internal.example.org:5432/app?sslmode=require"
}

variable "api_key" {
  type      = string
  sensitive = true
}

# Names that mention secrets but hold lengths, URLs, paths, placeholders or references.
resource "aws_lambda_function" "settings" {
  function_name = "cs-fixture-settings"
  role          = "arn:aws:iam::123456789012:role/lambda"
  handler       = "index.handler"
  runtime       = "nodejs20.x"
  filename      = "lambda.zip"

  environment {
    variables = {
      PASSWORD_MIN_LENGTH = "12"
      TOKEN_ENDPOINT      = "https://auth.example.org/oauth/token"
      API_KEY_SSM_PATH    = "/prod/api/key"
      DB_PASSWORD         = "changeme"
      API_KEY             = var.api_key
    }
  }
}

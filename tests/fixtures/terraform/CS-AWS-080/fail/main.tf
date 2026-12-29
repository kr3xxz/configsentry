resource "aws_lambda_function" "api" {
  function_name = "cs-fixture-api"
  role          = "arn:aws:iam::123456789012:role/lambda"
  handler       = "index.handler"
  runtime       = "nodejs20.x"
  filename      = "lambda.zip"

  environment {
    variables = {
      LOG_LEVEL   = "info"
      DB_PASSWORD = "S3cure-Fixture-Pa55" # expect: CS-AWS-080
    }
  }
}

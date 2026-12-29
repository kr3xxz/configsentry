# The variable name is harmless, the value is an access key.
resource "aws_lambda_function" "uploader" {
  function_name = "cs-fixture-uploader"
  role          = "arn:aws:iam::123456789012:role/lambda"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "lambda.zip"

  environment {
    variables = {
      UPLOAD_ID = "AKIAFIXTUREFIXTURE05" # expect: CS-AWS-080
    }
  }
}

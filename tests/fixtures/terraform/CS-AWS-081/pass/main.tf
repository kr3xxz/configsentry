resource "aws_lambda_function_url" "signed" {
  function_name      = "cs-fixture-function"
  authorization_type = "AWS_IAM"
}

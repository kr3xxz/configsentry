resource "aws_lambda_function_url" "open" {
  function_name      = "cs-fixture-function"
  authorization_type = "NONE" # expect: CS-AWS-081
}

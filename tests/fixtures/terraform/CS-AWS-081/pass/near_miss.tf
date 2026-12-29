# IAM-authenticated URL with a permissive CORS block: any origin may call it from a
# browser, but each request must still be signed.
resource "aws_lambda_function_url" "signed_with_cors" {
  function_name      = "cs-fixture-function"
  authorization_type = "AWS_IAM"

  cors {
    allow_origins = ["*"]
    allow_methods = ["GET"]
  }
}

# An API Gateway method without authorisation is a different resource type.
resource "aws_api_gateway_method" "open_method" {
  rest_api_id   = "abc123"
  resource_id   = "def456"
  http_method   = "GET"
  authorization = "NONE"
}
